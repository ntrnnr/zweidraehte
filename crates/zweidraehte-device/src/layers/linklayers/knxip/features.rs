//! Compile-time feature traits for the KNX/IP link layer.
//!
//! Each optional feature (routing, remote config, tunneling, TCP) is
//! represented by a trait with two marker-type implementations: an
//! enabled variant that delegates to the real server/handler/manager,
//! and a disabled variant whose associated types are zero-size and whose
//! methods are trivial no-ops that LLVM eliminates entirely.
//!
//! The [`Features`] struct bundles all four feature selections into a
//! single type parameter `F` on [`KnxNetIpBuilder`](super::KnxNetIpBuilder) and [`KnxNetIp`](super::KnxNetIp),
//! keeping the generic signatures manageable.
//!
//! # Binary size impact
//!
//! When a feature is disabled, its `Server`/`Handler`/`Manager` type is
//! `()` (zero bytes). All dispatch methods return empty results or
//! `pending()` futures with `Infallible` event types. The compiler
//! monomorphizes the containing structs and event loops per-configuration,
//! so disabled feature code is never linked into the final binary.

use super::KnxNetIpContext;

use core::future::pending;
use core::marker::PhantomData;
use core::net::{Ipv4Addr, SocketAddrV4};

use embassy_sync::channel::DynamicSender;
use heapless::Vec;

use crate::buffers::{Buffer, DynBufferManager};
use zweidraehte_proto::messages::builder::IndicationMessage;
use zweidraehte_proto::messages::knx::KnxMessageBuffer;
use zweidraehte_proto::messages::knxip::KNXnetIPServiceType;
use zweidraehte_proto::messages::knxip::substructs::{self, SupportedService};

use crate::layers::transport::cemi::CemiEvent;
use crate::{KNX_PORT, SYSTEM_SETUP_MULTICAST_ADDRESS};

use super::secure::{IpSecureFeature, NoIpSecure};
use super::services::remote_config::RemoteConfigurationServer;
use super::services::routing::RoutingServer;
use super::{EndpointType, PendingResponse, ServerContext, ServerError};

// ============================================================================
// Feature Set Trait + Features Bundle
// ============================================================================

/// Bundles all five feature selections into associated types.
///
/// Implemented by [`Features<R, RC, TUN, TCP, IPS>`] for all valid
/// combinations of feature markers. The fifth slot (`IpSecure`)
/// defaults to `NoIpSecure` so existing aliases keep compiling without
/// spelling it out.
pub trait FeatureSet {
    type Routing: RoutingFeature;
    type RemoteConfig: RemoteConfigFeature;
    type Tunneling: TunnelingFeature;
    type Tcp: TcpFeature;
    type IpSecure: IpSecureFeature;

    /// PID_KNXNETIP_DEVICE_CAPABILITIES bitfield derived from enabled features.
    ///
    /// | Bit | Capability                        |
    /// |-----|-----------------------------------|
    /// |  0  | Device Management (always set)    |
    /// |  1  | Tunneling                         |
    /// |  2  | Routing                           |
    /// |  3  | Remote Logging (not implemented)  |
    /// |  4  | Remote Config & Diagnosis         |
    /// |  5  | Object Server (not implemented)   |
    ///
    /// Bit 7 ("Security") announces KNX IP Secure support and is set
    /// from `IpSecure::ENABLED` — with the secure dispatch path wired,
    /// an enabled feature set actually answers secure traffic.
    const KNXNETIP_DEVICE_CAPABILITIES: u16 = 0x0001 // Device Management always present
        | if Self::Routing::ENABLED { 1 << 2 } else { 0 }
        | if Self::Tunneling::ENABLED { 1 << 1 } else { 0 }
        | if Self::RemoteConfig::ENABLED { 1 << 4 } else { 0 }
        | if Self::IpSecure::ENABLED { 1 << 7 } else { 0 };
}

/// Bundle of feature marker types, parameterizing the KNX/IP link layer.
///
/// All five type parameters default to the disabled variant, so
/// `Features` (with no arguments) means "everything off."
pub struct Features<
    R: RoutingFeature = NoRouting,
    RC: RemoteConfigFeature = NoRemoteConfig,
    TUN: TunnelingFeature = NoTunneling,
    TCP: TcpFeature = NoTcp,
    IPS: IpSecureFeature = NoIpSecure,
> {
    _phantom: PhantomData<(R, RC, TUN, TCP, IPS)>,
}

impl<R, RC, TUN, TCP, IPS> FeatureSet for Features<R, RC, TUN, TCP, IPS>
where
    R: RoutingFeature,
    RC: RemoteConfigFeature,
    TUN: TunnelingFeature,
    TCP: TcpFeature,
    IPS: IpSecureFeature,
{
    type Routing = R;
    type RemoteConfig = RC;
    type Tunneling = TUN;
    type Tcp = TCP;
    type IpSecure = IPS;
}

/// All features disabled.
pub type DefaultFeatures = Features<NoRouting, NoRemoteConfig, NoTunneling, NoTcp, NoIpSecure>;

// ============================================================================
// Common Feature Configurations
// ============================================================================

/// KNX/IP Device (UDP only): routing + remote config.
///
/// Standard feature set for a KNX/IP routing device without TCP support.
pub type KnxIpDeviceUdp = Features<WithRouting, WithRemoteConfig, NoTunneling, NoTcp, NoIpSecure>;

/// KNX/IP Device (UDP + TCP): routing + remote config + TCP.
///
/// Standard feature set for a KNX/IP routing device with TCP support
/// (Core service family v2).
pub type KnxIpDeviceTcp = Features<WithRouting, WithRemoteConfig, NoTunneling, WithTcp, NoIpSecure>;

/// KNX/IP Interface (UDP only): tunneling + remote config.
///
/// Standard feature set for a KNX/IP tunneling interface without TCP.
/// `N` is the maximum number of tunneling slots (additional individual addresses).
pub type KnxIpInterfaceUdp<const N: usize> = Features<NoRouting, WithRemoteConfig, WithTunneling<N>, NoTcp, NoIpSecure>;

/// KNX/IP Interface (UDP + TCP): tunneling + remote config + TCP.
///
/// Standard feature set for a KNX/IP tunneling interface with TCP support
/// (Core service family v2).
/// `N` is the maximum number of tunneling slots (additional individual addresses).
pub type KnxIpInterfaceTcp<const N: usize> =
    Features<NoRouting, WithRemoteConfig, WithTunneling<N>, WithTcp, NoIpSecure>;

/// KNX IP Secure Interface (TCP, secure unicast sessions enabled).
///
/// Tunneling + remote config + TCP, with the `0x09xx` secure
/// service-type range dispatched to the session state machine
/// (`SESSION_REQUEST` handshake, `SECURE_WRAPPER` unwrap/wrap,
/// secured-service-family enforcement). Only available with the
/// `ip-secure` cargo feature. `N` is the tunneling slot count and the
/// secure session pool size (sessions are TCP-only, 1:1 per stream).
#[cfg(feature = "ip-secure")]
pub type KnxIpSecureInterfaceTcp<const N: usize> =
    Features<NoRouting, WithRemoteConfig, WithTunneling<N>, WithTcp, super::secure::WithIpSecure<N>>;

/// Secure KNX IP device: routing as the medium plus secure unicast
/// sessions and secure routing. This is the 03/08/09 §2.5.1.1 "KNX IP
/// end device" profile, where multicast communication (§2.2.2) is
/// mandatory. `N` is the tunneling slot / secure session pool size.
#[cfg(feature = "ip-secure")]
pub type KnxIpSecureDeviceTcp<const N: usize> =
    Features<WithRouting, WithRemoteConfig, WithTunneling<N>, WithTcp, super::secure::WithIpSecure<N>>;

/// KNX IP Secure routing device (UDP + TCP): secure multicast routing +
/// remote config + IP Secure, with TCP but **no** tunnelling.
///
/// The routing-only flavour of the 03/08/09 §2.5.1.1 "KNX IP end device"
/// profile. TCP is not optional here despite the absence of tunnelling:
/// that profile table makes *KNXnet/IP Core* **`v02`** mandatory for every
/// KNX IP Secure profile (bare `v02`, where `(v02)` would mean optional),
/// and 03/08/02 Core §9.2 lists `IPV4_TCP` as **Required** for a Core v2
/// server. A secure build without TCP would announce Core v1, which makes
/// ETS fall back to a 15-byte APDU and abort commissioning at the 23-byte
/// secure exchange.
///
/// Tunnelling, by contrast, *is* optional for a KNX IP end device (`(v02)`
/// in the same table), which is why this preset omits it.
///
/// `N` sizes the `WithIpSecure` session pool. Sessions are TCP-only
/// (§2.2.3.3) with a 1:1 session-per-stream affinity, so `N` must be at
/// least 1.
#[cfg(feature = "ip-secure")]
pub type KnxIpSecureRoutingTcp<const N: usize> =
    Features<WithRouting, WithRemoteConfig, NoTunneling, WithTcp, super::secure::WithIpSecure<N>>;

// ============================================================================
// Routing Feature
// ============================================================================

/// Compile-time feature slot for KNX/IP Routing.
///
/// The enabled variant ([`WithRouting`]) stores a `RoutingServer` and
/// delegates all dispatch calls. The disabled variant ([`NoRouting`])
/// uses `Server = ()` and returns empty results from all methods.
pub trait RoutingFeature: 'static {
    const ENABLED: bool;
    type Server;

    fn create_server(multicast_addr: Ipv4Addr, port: u16) -> Self::Server;
    fn supported_service() -> Option<SupportedService>;
    fn endpoints(multicast_addr: Ipv4Addr) -> Vec<EndpointType, 4>;
    fn service_types() -> Vec<KNXnetIPServiceType, 4>;
    fn supports_requests() -> bool;

    // Dispatch: receiving frames from the network.
    fn on_indication(
        server: &mut Self::Server,
        service_type: KNXnetIPServiceType,
        data: &[u8],
        source: SocketAddrV4,
        context: &ServerContext<'_, impl KnxNetIpContext>,
    ) -> impl core::future::Future<Output = Result<Vec<PendingResponse, 4>, ServerError>>;

    // Dispatch: sending frames from the stack to the network.
    fn on_request(
        server: &mut Self::Server,
        message: &KnxMessageBuffer<Buffer<'static>>,
        context: &ServerContext<'_, impl KnxNetIpContext>,
    ) -> impl core::future::Future<Output = Result<Vec<PendingResponse, 4>, ServerError>>;

    /// Whether the server handles this service type on this socket.
    fn handles(service_type: KNXnetIPServiceType, socket_idx: usize, server_socket_indices: &[usize]) -> bool;

    /// Retarget the outbound routing multicast group. Called by the
    /// runtime rebind path after `PID_ROUTING_MULTICAST_ADDRESS`
    /// changes (03/02/06 §4.3.5.3.5.1). Disabled-routing impls
    /// default to a no-op.
    fn set_multicast_addr(_server: &Self::Server, _addr: Ipv4Addr) {}

    /// Current outbound routing multicast group — destination of
    /// secure-routing TIMER_NOTIFY frames (03/08/09 §2.2.2.4.1).
    /// `None` when routing is disabled.
    fn multicast_addr(_server: &Self::Server) -> Option<Ipv4Addr> {
        None
    }

    /// Hand the oldest received routing frame to the network layer.
    /// Completes once it is delivered; the caller then calls
    /// [`pop_forwarded`](Self::pop_forwarded). Disabled-routing impls
    /// pend forever.
    fn forward_queued(
        _server: &Self::Server,
        _buffers: &DynBufferManager<'static>,
        _ind_tx: DynamicSender<'_, IndicationMessage<Buffer<'static>>>,
    ) -> impl core::future::Future<Output = ()> {
        pending()
    }

    /// Remove the frame a completed [`forward_queued`](Self::forward_queued)
    /// delivered.
    fn pop_forwarded(_server: &mut Self::Server) {}
}

/// Routing is enabled — delegates to `RoutingServer`.
pub struct WithRouting;

impl RoutingFeature for WithRouting {
    const ENABLED: bool = true;
    type Server = RoutingServer;

    fn create_server(multicast_addr: Ipv4Addr, port: u16) -> Self::Server {
        RoutingServer::new(multicast_addr, port)
    }

    fn supported_service() -> Option<SupportedService> {
        Some(SupportedService { family: substructs::ServiceFamily::Routing, version: 1 })
    }

    fn endpoints(multicast_addr: Ipv4Addr) -> Vec<EndpointType, 4> {
        let mut eps = Vec::new();
        let _ = eps.push(EndpointType::new(multicast_addr, KNX_PORT));
        eps
    }

    fn service_types() -> Vec<KNXnetIPServiceType, 4> {
        let mut st = Vec::new();
        let _ = st.push(KNXnetIPServiceType::RoutingIndication);
        let _ = st.push(KNXnetIPServiceType::RoutingBusy);
        let _ = st.push(KNXnetIPServiceType::RoutingLostMessage);
        let _ = st.push(KNXnetIPServiceType::RoutingSystemBroadcast);
        st
    }

    fn supports_requests() -> bool {
        true
    }

    async fn on_indication(
        server: &mut Self::Server,
        service_type: KNXnetIPServiceType,
        data: &[u8],
        source: SocketAddrV4,
        context: &ServerContext<'_, impl KnxNetIpContext>,
    ) -> Result<Vec<PendingResponse, 4>, ServerError> {
        use super::services::KnxNetIpServer;
        server.on_indication(service_type, data, source, context).await
    }

    async fn on_request(
        server: &mut Self::Server,
        message: &KnxMessageBuffer<Buffer<'static>>,
        context: &ServerContext<'_, impl KnxNetIpContext>,
    ) -> Result<Vec<PendingResponse, 4>, ServerError> {
        use super::services::KnxNetIpServer;
        server.on_request(message, context).await
    }

    fn handles(service_type: KNXnetIPServiceType, socket_idx: usize, server_socket_indices: &[usize]) -> bool {
        Self::service_types().contains(&service_type) && server_socket_indices.contains(&socket_idx)
    }

    fn set_multicast_addr(server: &Self::Server, addr: Ipv4Addr) {
        server.set_multicast_addr(addr);
    }

    fn multicast_addr(server: &Self::Server) -> Option<Ipv4Addr> {
        Some(server.multicast_addr())
    }

    async fn forward_queued(
        server: &Self::Server,
        buffers: &DynBufferManager<'static>,
        ind_tx: DynamicSender<'_, IndicationMessage<Buffer<'static>>>,
    ) {
        server.forward_queued(buffers, ind_tx).await
    }

    fn pop_forwarded(server: &mut Self::Server) {
        server.pop_forwarded();
    }
}

/// Routing is disabled — zero-cost no-op.
pub struct NoRouting;

impl RoutingFeature for NoRouting {
    const ENABLED: bool = false;
    type Server = ();

    fn create_server(_multicast_addr: Ipv4Addr, _port: u16) -> Self::Server {}
    fn supported_service() -> Option<SupportedService> {
        None
    }
    fn endpoints(_multicast_addr: Ipv4Addr) -> Vec<EndpointType, 4> {
        Vec::new()
    }
    fn service_types() -> Vec<KNXnetIPServiceType, 4> {
        Vec::new()
    }
    fn supports_requests() -> bool {
        false
    }

    async fn on_indication(
        _server: &mut Self::Server,
        _service_type: KNXnetIPServiceType,
        _data: &[u8],
        _source: SocketAddrV4,
        _context: &ServerContext<'_, impl KnxNetIpContext>,
    ) -> Result<Vec<PendingResponse, 4>, ServerError> {
        Ok(Vec::new())
    }

    async fn on_request(
        _server: &mut Self::Server,
        _message: &KnxMessageBuffer<Buffer<'static>>,
        _context: &ServerContext<'_, impl KnxNetIpContext>,
    ) -> Result<Vec<PendingResponse, 4>, ServerError> {
        Err(ServerError::Unsupported)
    }

    fn handles(_service_type: KNXnetIPServiceType, _socket_idx: usize, _server_socket_indices: &[usize]) -> bool {
        false
    }
}

// ============================================================================
// Remote Config Feature
// ============================================================================

/// Compile-time feature slot for Remote Diagnostics & Configuration.
pub trait RemoteConfigFeature: 'static {
    const ENABLED: bool;
    type Server;

    fn create_server() -> Self::Server;
    fn supported_service() -> Option<SupportedService>;
    fn endpoints() -> Vec<EndpointType, 4>;
    fn service_types() -> Vec<KNXnetIPServiceType, 4>;

    fn on_indication(
        server: &mut Self::Server,
        service_type: KNXnetIPServiceType,
        data: &[u8],
        source: SocketAddrV4,
        context: &ServerContext<'_, impl KnxNetIpContext>,
    ) -> impl core::future::Future<Output = Result<Vec<PendingResponse, 4>, ServerError>>;

    fn handles(service_type: KNXnetIPServiceType, socket_idx: usize, server_socket_indices: &[usize]) -> bool;
}

/// Remote config is enabled — delegates to `RemoteConfigurationServer`.
pub struct WithRemoteConfig;

impl RemoteConfigFeature for WithRemoteConfig {
    const ENABLED: bool = true;
    type Server = RemoteConfigurationServer;

    fn create_server() -> Self::Server {
        RemoteConfigurationServer::new()
    }

    fn supported_service() -> Option<SupportedService> {
        Some(SupportedService { family: substructs::ServiceFamily::RemoteConfigAndDiag, version: 1 })
    }

    fn endpoints() -> Vec<EndpointType, 4> {
        // Remote Config listens on the spec-fixed System Setup
        // multicast — independent of PID_ROUTING_MULTICAST_ADDRESS.
        let mut eps = Vec::new();
        let _ = eps.push(EndpointType::new(SYSTEM_SETUP_MULTICAST_ADDRESS, KNX_PORT));
        eps
    }

    fn service_types() -> Vec<KNXnetIPServiceType, 4> {
        let mut st = Vec::new();
        let _ = st.push(KNXnetIPServiceType::RemoteDiagnosticRequest);
        let _ = st.push(KNXnetIPServiceType::RemoteBasicConfigurationRequest);
        let _ = st.push(KNXnetIPServiceType::RemoteResetRequest);
        st
    }

    async fn on_indication(
        server: &mut Self::Server,
        service_type: KNXnetIPServiceType,
        data: &[u8],
        source: SocketAddrV4,
        context: &ServerContext<'_, impl KnxNetIpContext>,
    ) -> Result<Vec<PendingResponse, 4>, ServerError> {
        use super::services::KnxNetIpServer;
        server.on_indication(service_type, data, source, context).await
    }

    fn handles(service_type: KNXnetIPServiceType, socket_idx: usize, server_socket_indices: &[usize]) -> bool {
        Self::service_types().contains(&service_type) && server_socket_indices.contains(&socket_idx)
    }
}

/// Remote config is disabled — zero-cost no-op.
pub struct NoRemoteConfig;

impl RemoteConfigFeature for NoRemoteConfig {
    const ENABLED: bool = false;
    type Server = ();

    fn create_server() -> Self::Server {}
    fn supported_service() -> Option<SupportedService> {
        None
    }
    fn endpoints() -> Vec<EndpointType, 4> {
        Vec::new()
    }
    fn service_types() -> Vec<KNXnetIPServiceType, 4> {
        Vec::new()
    }

    async fn on_indication(
        _server: &mut Self::Server,
        _service_type: KNXnetIPServiceType,
        _data: &[u8],
        _source: SocketAddrV4,
        _context: &ServerContext<'_, impl KnxNetIpContext>,
    ) -> Result<Vec<PendingResponse, 4>, ServerError> {
        Ok(Vec::new())
    }

    fn handles(_service_type: KNXnetIPServiceType, _socket_idx: usize, _server_socket_indices: &[usize]) -> bool {
        false
    }
}

// ============================================================================
// Tunneling Feature
// ============================================================================

/// A tunnelled frame addressed to the device's own stack, on its way to the
/// network layer.
pub type LocalTunnelFrame = IndicationMessage<Buffer<'static>>;

/// The queue in which tunnelled frames for the device's own stack wait for
/// room in the network layer's channel (see `deliver_tunnel_frame`). Its
/// type comes from the tunnelling feature, so a device without a
/// tunnelling server carries no queue at all.
pub trait LocalTunnelFrames: Default + 'static {
    fn is_empty(&self) -> bool;

    /// Queue a frame at the back; hands it back when the queue is full.
    fn push_back(&mut self, frame: LocalTunnelFrame) -> Result<(), LocalTunnelFrame>;

    /// Put a frame that could not be sent back at the front.
    fn push_front(&mut self, frame: LocalTunnelFrame) -> Result<(), LocalTunnelFrame>;

    fn pop_front(&mut self) -> Option<LocalTunnelFrame>;
}

/// How many tunnelled frames addressed to the device's own stack may wait
/// for the network layer. A tunnelling client sends one frame per
/// TUNNELLING_ACK round trip, far slower than the network layer takes
/// them, so the queue fills only while the stack is stalled.
pub(super) const MAX_LOCAL_TUNNEL_FRAMES: usize = 4;

impl LocalTunnelFrames for heapless::Deque<LocalTunnelFrame, MAX_LOCAL_TUNNEL_FRAMES> {
    fn is_empty(&self) -> bool {
        heapless::Deque::is_empty(self)
    }

    fn push_back(&mut self, frame: LocalTunnelFrame) -> Result<(), LocalTunnelFrame> {
        heapless::Deque::push_back(self, frame)
    }

    fn push_front(&mut self, frame: LocalTunnelFrame) -> Result<(), LocalTunnelFrame> {
        heapless::Deque::push_front(self, frame)
    }

    fn pop_front(&mut self) -> Option<LocalTunnelFrame> {
        heapless::Deque::pop_front(self)
    }
}

/// The queue of a device without a tunnelling server: no tunnelled frame
/// ever arrives, so it is always empty and takes no memory.
#[derive(Default)]
pub struct NoLocalTunnelFrames;

impl LocalTunnelFrames for NoLocalTunnelFrames {
    fn is_empty(&self) -> bool {
        true
    }

    fn push_back(&mut self, frame: LocalTunnelFrame) -> Result<(), LocalTunnelFrame> {
        Err(frame)
    }

    fn push_front(&mut self, frame: LocalTunnelFrame) -> Result<(), LocalTunnelFrame> {
        Err(frame)
    }

    fn pop_front(&mut self) -> Option<LocalTunnelFrame> {
        None
    }
}

/// Compile-time feature slot for KNX/IP Tunneling.
///
/// Controls whether the connection manager includes a
/// `TunnelConnectionHandler` and whether tunneling connections can
/// be accepted. The associated `Tunnel` type selects the concrete
/// `TunnelingConnectedHandler` implementation for the tunneling slot
/// in `CompositeHandlers`.
#[allow(private_interfaces)] // Handler construction returns an internal CompositeHandlers collection.
pub trait TunnelingFeature: 'static {
    const ENABLED: bool;

    /// Maximum number of tunneling slots (additional individual addresses).
    ///
    /// Used to size Vecs in the connection manager and server context.
    /// `0` when tunneling is disabled.
    const CAPACITY: usize;

    /// The tunnel slot; its `ConnectedHandler` bound names the link-layer
    /// context, so it is stated where that context is known.
    type Tunnel: 'static;

    /// Per-feature static storage carried inside [`KnxNetIpResources`](super::KnxNetIpResources).
    ///
    /// `()` for `NoTunneling` (zero bytes), `TunnelOccupancy`
    /// for `WithTunneling<N>`. Stored once at the resource level so it
    /// outlives the runtime and can be shared by reference with a
    /// composite address checker (see `IpInterfaceAddressChecker`).
    type Resources: Default + 'static;

    /// The queue for tunnelled frames addressed to the device's own stack:
    /// [`NoLocalTunnelFrames`] without tunnelling, a short deque with it.
    type LocalFrames: LocalTunnelFrames;

    fn supported_service() -> Option<SupportedService>;

    /// Build the composite handler collection for the connection manager.
    ///
    /// Device Management is mandatory; the tunneling
    /// slot is selected by `Self::Tunnel`.
    ///
    /// The `cemi_sender` is the link-layer-side endpoint for sending cEMI
    /// events to the [`CemiTransportLayer`](crate::layers::transport::cemi::CemiTransportLayer).
    ///
    /// `resources` is `&Self::Resources` — `WithTunneling` borrows the
    /// occupancy counter from it for the tunnel handler to publish into;
    /// `NoTunneling` ignores it.
    fn build_handlers<'a, CTX: KnxNetIpContext>(
        context: &'a CTX,
        cemi_sender: embassy_sync::channel::DynamicSender<'a, CemiEvent>,
        resources: &'a Self::Resources,
    ) -> super::connections::CompositeHandlers<'a, CTX, Self::Tunnel>
    where
        Self::Tunnel: super::connections::ConnectedHandler<&'a CTX>;
}

/// Tunneling is enabled.
///
/// The const generic `N` is the maximum number of tunneling slots
/// (additional individual addresses).
pub struct WithTunneling<const N: usize>;

#[allow(private_interfaces)]
impl<const N: usize> TunnelingFeature for WithTunneling<N> {
    const ENABLED: bool = true;
    const CAPACITY: usize = N;
    type Tunnel = super::connections::WithTunnel<N>;
    type Resources = super::connections::TunnelOccupancy;
    type LocalFrames = heapless::Deque<LocalTunnelFrame, MAX_LOCAL_TUNNEL_FRAMES>;

    fn supported_service() -> Option<SupportedService> {
        // Tunnelling v2 (03/08/04, from AN185): the Extended CRI, the
        // Tunnelling Feature services and the Tunnelling Info DIB, all of
        // which the tunnel server implements.
        Some(SupportedService { family: substructs::ServiceFamily::Tunneling, version: 2 })
    }

    fn build_handlers<'a, CTX>(
        context: &'a CTX,
        cemi_sender: embassy_sync::channel::DynamicSender<'a, CemiEvent>,
        resources: &'a Self::Resources,
    ) -> super::connections::CompositeHandlers<'a, CTX, Self::Tunnel>
    where
        // Mirrors the trait's early-bound `'a`; the trait's handler bound
        // holds by the concrete impl of `Self::Tunnel`.
        CTX: KnxNetIpContext + 'a,
    {
        let dev_mgmt = super::connections::DeviceMgmtConnectionHandler::new(
            context.property_handler(),
            context,
            context.buffer_manager(),
            cemi_sender,
        );

        // The tunnel slots read PID_ADDITIONAL_INDIVIDUAL_ADDRESSES from the
        // context whenever they need it, so address edits apply at once.
        let ext_info = context.extended_device_information();
        let tunnel = super::connections::TunnelConnectionHandler::<&'a CTX, N>::new(
            context,
            context,
            ext_info.device_descriptor_type0,
            context.manufacturer_code(),
            ext_info.max_local_apdu_len,
            resources,
        );

        super::connections::CompositeHandlers::new(dev_mgmt, tunnel)
    }
}

/// Tunneling is disabled.
pub struct NoTunneling;

#[allow(private_interfaces)]
impl TunnelingFeature for NoTunneling {
    const ENABLED: bool = false;
    const CAPACITY: usize = 0;
    type Tunnel = super::connections::NoTunnel;
    type Resources = ();
    type LocalFrames = NoLocalTunnelFrames;

    fn supported_service() -> Option<SupportedService> {
        None
    }

    fn build_handlers<'a, CTX>(
        context: &'a CTX,
        cemi_sender: embassy_sync::channel::DynamicSender<'a, CemiEvent>,
        _resources: &'a Self::Resources,
    ) -> super::connections::CompositeHandlers<'a, CTX, Self::Tunnel>
    where
        // Mirrors the trait's early-bound `'a`; the trait's handler bound
        // holds by the concrete impl of `Self::Tunnel`.
        CTX: KnxNetIpContext + 'a,
    {
        let dev_mgmt = super::connections::DeviceMgmtConnectionHandler::new(
            context.property_handler(),
            context,
            context.buffer_manager(),
            cemi_sender,
        );

        super::connections::CompositeHandlers::new(dev_mgmt, ())
    }
}

// ============================================================================
// TCP Feature
// ============================================================================

use super::transport::{TcpEvent, TcpManager};
use zweidraehte_platform::IpTransport;

/// Compile-time feature slot for TCP transport.
///
/// The associated `Manager<...>` type is the concrete owner of TCP
/// state. [`WithTcp`] maps it to the real `TcpManager`; [`NoTcp`]
/// maps it to [`NoTcpManager`] — a ZST whose every dispatch method
/// returns the empty/idle answer. LLVM monomorphises the `NoTcp` path
/// down to nothing: the field disappears, the select-arm folds to
/// `pending::<Infallible>`, and the bind / write / close call sites
/// inline to no-ops.
///
/// All TCP-touching code paths go through these static-dispatch
/// methods rather than calling `TcpManager::*` directly, so `NoTcp`
/// users pay zero bytes and zero cycles.
#[allow(private_interfaces)] // Manager bounds reference internal types
pub trait TcpFeature: 'static {
    /// Whether TCP is enabled (affects Core service family version).
    const ENABLED: bool;

    /// Concrete manager type. `TcpManager<...>` for [`WithTcp`], a
    /// zero-sized [`NoTcpManager`] for [`NoTcp`].
    type Manager<T: IpTransport, const MAX_TCP_STREAMS: usize, const MAX_CHANNELS: usize, const TCP_BUF_SZ: usize>;

    /// Construct a new manager. ZST for `NoTcp`.
    fn new<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>() -> Self::Manager<T, MS, MC, TBS>;

    /// Bind the TCP listener (no-op for `NoTcp`).
    fn bind<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>(
        manager: &mut Self::Manager<T, MS, MC, TBS>,
        ctx: &<T::TcpListener as zweidraehte_platform::AsyncTcpListener>::Context,
        options: zweidraehte_platform::TcpListenerOptions,
    );

    /// `true` if any TCP connection slot is occupied.
    fn has_active_connections<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>(
        manager: &Self::Manager<T, MS, MC, TBS>,
    ) -> bool;

    /// Periodic idle-timeout sweep. Returns the events for the runtime
    /// to act on (close + channel-id list).
    fn check_idle_timeouts<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>(
        manager: &mut Self::Manager<T, MS, MC, TBS>,
    ) -> Vec<TcpEvent<MC>, MS>;

    /// Poll for the next TCP event. Pends forever for `NoTcp`.
    fn next_event<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>(
        manager: &mut Self::Manager<T, MS, MC, TBS>,
        buffer_manager: &DynBufferManager<'static>,
    ) -> impl core::future::Future<Output = TcpEvent<MC>>;

    /// Add a KNX/IP channel id to the TCP-stream-vs-channel tracking.
    /// No-op for `NoTcp`.
    fn add_channel<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>(
        manager: &mut Self::Manager<T, MS, MC, TBS>,
        tcp_idx: usize,
        channel_id: u8,
    );

    /// Remove a KNX/IP channel id from the TCP-stream tracking.
    /// No-op for `NoTcp`.
    fn remove_channel<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>(
        manager: &mut Self::Manager<T, MS, MC, TBS>,
        tcp_idx: usize,
        channel_id: u8,
    );

    /// Write a response on a specific TCP connection. Returns `Err(())`
    /// for `NoTcp` so the runtime closes the (non-existent) connection
    /// — the path is dead-code-eliminated.
    fn write_to<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>(
        manager: &mut Self::Manager<T, MS, MC, TBS>,
        tcp_idx: usize,
        data: &[u8],
    ) -> impl core::future::Future<Output = Result<(), ()>>;

    /// Close a TCP connection. Returns the channel-id list active on it.
    fn close<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>(
        manager: &mut Self::Manager<T, MS, MC, TBS>,
        tcp_idx: usize,
    ) -> Vec<u8, MC>;
}

/// TCP is enabled — `Manager = TcpManager<...>`.
pub struct WithTcp;

#[allow(private_interfaces)]
impl TcpFeature for WithTcp {
    const ENABLED: bool = true;

    type Manager<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize> = TcpManager<T, MS, MC, TBS>;

    fn new<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>() -> Self::Manager<T, MS, MC, TBS> {
        TcpManager::new()
    }

    fn bind<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>(
        manager: &mut Self::Manager<T, MS, MC, TBS>,
        ctx: &<T::TcpListener as zweidraehte_platform::AsyncTcpListener>::Context,
        options: zweidraehte_platform::TcpListenerOptions,
    ) {
        match manager.bind(ctx, options) {
            Ok(()) => {}
            Err(_e) => {
                error!("Failed to bind TCP listener: {:?}", _e);
            }
        }
    }

    fn has_active_connections<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>(
        manager: &Self::Manager<T, MS, MC, TBS>,
    ) -> bool {
        manager.has_active_connections()
    }

    fn check_idle_timeouts<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>(
        manager: &mut Self::Manager<T, MS, MC, TBS>,
    ) -> Vec<TcpEvent<MC>, MS> {
        manager.check_idle_timeouts()
    }

    async fn next_event<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>(
        manager: &mut Self::Manager<T, MS, MC, TBS>,
        buffer_manager: &DynBufferManager<'static>,
    ) -> TcpEvent<MC> {
        manager.next_event(buffer_manager).await
    }

    fn add_channel<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>(
        manager: &mut Self::Manager<T, MS, MC, TBS>,
        tcp_idx: usize,
        channel_id: u8,
    ) {
        if let Some(conn) = manager.connection_mut(tcp_idx) {
            conn.add_channel(channel_id);
        }
    }

    fn remove_channel<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>(
        manager: &mut Self::Manager<T, MS, MC, TBS>,
        tcp_idx: usize,
        channel_id: u8,
    ) {
        if let Some(conn) = manager.connection_mut(tcp_idx) {
            conn.remove_channel(channel_id);
        }
    }

    async fn write_to<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>(
        manager: &mut Self::Manager<T, MS, MC, TBS>,
        tcp_idx: usize,
        data: &[u8],
    ) -> Result<(), ()> {
        manager.write_to(tcp_idx, data).await
    }

    fn close<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>(
        manager: &mut Self::Manager<T, MS, MC, TBS>,
        tcp_idx: usize,
    ) -> Vec<u8, MC> {
        manager.close(tcp_idx)
    }
}

/// TCP is disabled — `Manager = NoTcpManager`, a ZST. Every dispatch
/// method folds to a no-op / empty / `pending()` future, so LLVM
/// eliminates the TCP code entirely from the binary.
pub struct NoTcp;

/// Zero-sized placeholder for the disabled-TCP case. Owned by the
/// runtime in place of `TcpManager` when `Tcp = NoTcp`; contains no
/// state and supports no operations.
pub struct NoTcpManager;

#[allow(private_interfaces)]
impl TcpFeature for NoTcp {
    const ENABLED: bool = false;

    type Manager<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize> = NoTcpManager;

    // `#[inline]` on every method so LLVM constant-folds the empty-bodied
    // / `false` / `Err(())` results into their call sites, eliminating
    // the entire TCP path from `NoTcp` binaries (idle-timeout sweeps,
    // select arms, channel-id tracking, response writes — all gone).

    #[inline]
    fn new<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>() -> Self::Manager<T, MS, MC, TBS> {
        NoTcpManager
    }

    #[inline]
    fn bind<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>(
        _manager: &mut Self::Manager<T, MS, MC, TBS>,
        _ctx: &<T::TcpListener as zweidraehte_platform::AsyncTcpListener>::Context,
        _options: zweidraehte_platform::TcpListenerOptions,
    ) {
    }

    #[inline]
    fn has_active_connections<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>(
        _manager: &Self::Manager<T, MS, MC, TBS>,
    ) -> bool {
        false
    }

    #[inline]
    fn check_idle_timeouts<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>(
        _manager: &mut Self::Manager<T, MS, MC, TBS>,
    ) -> Vec<TcpEvent<MC>, MS> {
        Vec::new()
    }

    #[inline]
    async fn next_event<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>(
        _manager: &mut Self::Manager<T, MS, MC, TBS>,
        _buffer_manager: &DynBufferManager<'static>,
    ) -> TcpEvent<MC> {
        core::future::pending::<TcpEvent<MC>>().await
    }

    #[inline]
    fn add_channel<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>(
        _manager: &mut Self::Manager<T, MS, MC, TBS>,
        _tcp_idx: usize,
        _channel_id: u8,
    ) {
    }

    #[inline]
    fn remove_channel<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>(
        _manager: &mut Self::Manager<T, MS, MC, TBS>,
        _tcp_idx: usize,
        _channel_id: u8,
    ) {
    }

    #[inline]
    async fn write_to<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>(
        _manager: &mut Self::Manager<T, MS, MC, TBS>,
        _tcp_idx: usize,
        _data: &[u8],
    ) -> Result<(), ()> {
        Err(())
    }

    #[inline]
    fn close<T: IpTransport, const MS: usize, const MC: usize, const TBS: usize>(
        _manager: &mut Self::Manager<T, MS, MC, TBS>,
        _tcp_idx: usize,
    ) -> Vec<u8, MC> {
        Vec::new()
    }
}
