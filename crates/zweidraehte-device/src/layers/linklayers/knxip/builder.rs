use core::marker::PhantomData;
use core::net::{Ipv4Addr, SocketAddrV4};

use embassy_sync::channel::DynamicSender;
use heapless::Vec;

use zweidraehte_platform::{IpTransport, TcpListenerOptions};

use crate::buffers::Buffer;
use crate::{
    DEFAULT_MULTICAST_ADDR, KNX_PORT, SYSTEM_SETUP_MULTICAST_ADDRESS,
    layers::transport::cemi::CemiTransportLayerEndpoints,
    layers::{Inbox, LinkLayerBuilder, LinkLayerBuilderBase, LinkLayerCapabilities},
};
use zweidraehte_proto::messages::{
    builder::{ConfirmationMessage, IndicationMessage, RequestMessage},
    knxip::{CONNECTION_HEADER_SIZE, KNXNETIP_HEADER_SIZE, substructs},
};

use super::definition::KnxNetIpDefinition;
use super::runtime::KnxNetIp;
use super::secure::IpSecureFeature;
use super::{
    EndpointType, KnxNetIpContext, KnxNetIpResources, NoSubnetLink, connections, features, services,
    transport::{SocketDescriptor, UdpManager},
};
use crate::rng::Rng;
use features::{FeatureSet, RemoteConfigFeature, RoutingFeature, TcpFeature, TunnelingFeature};

/// Map a feature's endpoint list to the indices of the deduplicated
/// sockets that carry them. A server owns a socket when its port
/// matches one of the server's registered endpoints.
fn collect_socket_indices_for(eps: &[EndpointType], descs: &[SocketDescriptor]) -> Vec<usize, 4> {
    let mut indices = Vec::<usize, 4>::new();
    for ep in eps {
        if let Some(idx) = descs.iter().position(|d| d.port() == ep.port())
            && !indices.contains(&idx)
        {
            let _ = indices.push(idx);
        }
    }
    indices
}

/// Builder for the KNX/IP link layer.
///
/// Parameterised by a single [`KnxNetIpDefinition`] `D`. The
/// numeric `const` parameters default off `D::*` so the typical
/// call site is just `KnxNetIpBuilder::<MyDevice>`; override
/// individual consts only when the trait defaults don't fit.
///
/// The discovery server (Core) and Device Management (connection type
/// 0x03) are always enabled — both are mandatory per KNX 3/8/1
/// Table 2. Every other optional feature comes from
/// `D::Features` (routing, tunneling, remote-config, TCP, IP Secure).
///
/// # Example
///
/// ```ignore
/// #[derive(Copy, Clone)]
/// struct MyDevice;
/// impl KnxNetIpDefinition for MyDevice {
///     type Transport = LinuxIpTransport;
///     type Features  = KnxIpDeviceTcp;
/// }
///
/// let builder = KnxNetIpBuilder::<MyDevice>::new(
///     "eth0", local_ipv4, control_endpoint, ());
/// ```
pub struct KnxNetIpBuilder<
    D: KnxNetIpDefinition,
    const MAX_SOCKETS: usize = { <D as KnxNetIpDefinition>::MAX_UDP_SOCKETS },
    const MAX_TCP_STREAMS: usize = { <D as KnxNetIpDefinition>::MAX_TCP_STREAMS },
    const MAX_CHANNELS: usize = { <D as KnxNetIpDefinition>::MAX_TCP_CHANNELS },
    const TUNNEL_CAPACITY: usize = { <D as KnxNetIpDefinition>::TUNNEL_CAPACITY },
    const MAX_CONNECTIONS: usize = { <D as KnxNetIpDefinition>::MAX_CONNECTIONS },
    const TCP_BUF_SZ: usize = { <D as KnxNetIpDefinition>::TCP_SCRATCH_BUF_SIZE },
> {
    interface_name: &'static str,
    local_addr: Ipv4Addr,
    control_endpoint: SocketAddrV4,
    routing_multicast_addr: Ipv4Addr,
    socket_ctx: <<D::Transport as IpTransport>::UdpSocket as zweidraehte_platform::AsyncUdpSocket>::Context,
    _def: PhantomData<D>,
}

/// What KNX IP Secure demands of the rest of a device's feature set.
///
/// An associated const, evaluated when a device's `build` references it:
/// a misconfigured device fails to build, and a device without IP Secure
/// passes both rules. `core::assert!` rather than `assert!`: the crate does
/// `#[macro_use] extern crate defmt`, whose `assert!` is not const.
struct IpSecureGuard<F, R>(PhantomData<(F, R)>);

impl<F: FeatureSet, R: Rng> IpSecureGuard<F, R> {
    const CHECK: () = {
        let ip_secure = <F::IpSecure as IpSecureFeature>::ENABLED;

        // 03/08/09 §2.5.1.1 makes *KNXnet/IP Core* **`v02`** mandatory for
        // every KNX IP Secure profile (bare `v02`; the table writes `(vnn)`
        // for optional features), and 03/08/02 Core §9.2 lists `IPV4_TCP` as
        // **Required** for a Core v2 server — Optional only in v1. Without
        // TCP the device announces `Core(v1)` (see `core_version` in
        // `build`), ETS falls back to a 15-byte APDU, and commissioning
        // aborts at the 23-byte secure exchange.
        core::assert!(
            !ip_secure || <F::Tcp as TcpFeature>::ENABLED,
            "KNX IP Secure requires TCP (Core v2): 03/08/09 §2.5.1.1 + 03/08/02 Core §9.2"
        );

        // The session handshake draws its key material from the device RNG,
        // which the default `NoRng` cannot supply (it panics). Plain IP never
        // draws from it and stays RNG-free.
        core::assert!(
            !ip_secure || R::SECURE,
            "KNX IP Secure needs a real random source: set `type Rng` on the device definition, not `NoRng`"
        );
    };
}

impl<
    D: KnxNetIpDefinition,
    const MAX_SOCKETS: usize,
    const MAX_TCP_STREAMS: usize,
    const MAX_CHANNELS: usize,
    const TUNNEL_CAPACITY: usize,
    const MAX_CONNECTIONS: usize,
    const TCP_BUF_SZ: usize,
> KnxNetIpBuilder<D, MAX_SOCKETS, MAX_TCP_STREAMS, MAX_CHANNELS, TUNNEL_CAPACITY, MAX_CONNECTIONS, TCP_BUF_SZ>
{
    /// Create a new builder with the network interface to bind to.
    ///
    /// The discovery server is always enabled (mandatory per KNX spec
    /// 3/8/2 §4.2). The `control_endpoint` HPAI is advertised in
    /// search and description responses. Routing multicast defaults to
    /// `224.0.23.12`; override with [`routing_multicast_addr`](Self::routing_multicast_addr).
    pub fn new(
        interface_name: &'static str,
        local_addr: Ipv4Addr,
        control_endpoint: SocketAddrV4,
        socket_ctx: <<D::Transport as IpTransport>::UdpSocket as zweidraehte_platform::AsyncUdpSocket>::Context,
    ) -> Self {
        Self {
            interface_name,
            local_addr,
            control_endpoint,
            routing_multicast_addr: DEFAULT_MULTICAST_ADDR,
            socket_ctx,
            _def: PhantomData,
        }
    }

    /// Override the routing multicast address.
    ///
    /// Defaults to `224.0.23.12` (the standard KNX multicast address).
    /// Custom addresses are used in some installations to separate
    /// routing domains or avoid conflicts with other KNX/IP routers on
    /// the same network segment.
    pub fn routing_multicast_addr(mut self, addr: Ipv4Addr) -> Self {
        self.routing_multicast_addr = addr;
        self
    }
}

// ============================================================================
// Build
// ============================================================================

impl<
    D: KnxNetIpDefinition,
    const MAX_SOCKETS: usize,
    const MAX_TCP_STREAMS: usize,
    const MAX_CHANNELS: usize,
    const TUNNEL_CAPACITY: usize,
    const MAX_CONNECTIONS: usize,
    const TCP_BUF_SZ: usize,
> KnxNetIpBuilder<D, MAX_SOCKETS, MAX_TCP_STREAMS, MAX_CHANNELS, TUNNEL_CAPACITY, MAX_CONNECTIONS, TCP_BUF_SZ>
{
    /// Build the KnxNetIp link layer.
    ///
    /// 1. Auto-derives supported services from the feature set.
    /// 2. Creates typed server instances (zero-size when disabled).
    /// 3. Deduplicates and creates UDP sockets.
    /// 4. Creates the connection manager with compile-time handler selection.
    /// 5. Returns the final `KnxNetIp` instance.
    // The parameters are the independently borrowed stack endpoints assembled
    // by the composition layer. A bundle would duplicate that ownership map.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build<'res, CTX: KnxNetIpContext, SUB: super::SubnetConnection<'res>>(
        self,
        resources: &'res KnxNetIpResources<D::Features>,
        context: &'res CTX,
        cemi_ll: CemiTransportLayerEndpoints<'res>,
        ind_tx: DynamicSender<'res, IndicationMessage<Buffer<'static>>>,
        conf_tx: DynamicSender<'res, ConfirmationMessage<Buffer<'static>>>,
        subnet_link: SUB,
    ) -> KnxNetIp<
        'res,
        D::Transport,
        D::Features,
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
        <<D::Features as FeatureSet>::Tunneling as TunnelingFeature>::Tunnel:
            connections::TunnelingConnectedHandler<&'res CTX, TUNNEL_CAPACITY>,
    {
        // What KNX IP Secure demands of the rest of the feature set, checked
        // for this device's features and random source; see `IpSecureGuard`.
        let () = IpSecureGuard::<D::Features, CTX::Rng>::CHECK;

        // ====================================================================
        // Auto-derive supported services from feature traits
        // ====================================================================

        let mut supported_services = Vec::<substructs::SupportedService, 6>::new();

        // Core v1: discovery, description, connection management over UDP.
        // Core v2 additionally requires TCP support (§9.2).
        let core_version = if <D::Features as FeatureSet>::Tcp::ENABLED { 2 } else { 1 };
        let _ = supported_services
            .push(substructs::SupportedService { family: substructs::ServiceFamily::Core, version: core_version });

        // Device Management v2: mandatory for all KNXnet/IP device classes (3/8/1 Table 2).
        let _ = supported_services
            .push(substructs::SupportedService { family: substructs::ServiceFamily::DeviceManagement, version: 2 });

        if let Some(svc) = <<D::Features as FeatureSet>::Routing as RoutingFeature>::supported_service() {
            let _ = supported_services.push(svc);
        }
        if let Some(svc) = <<D::Features as FeatureSet>::Tunneling as TunnelingFeature>::supported_service() {
            let _ = supported_services.push(svc);
        }
        if let Some(svc) = <<D::Features as FeatureSet>::RemoteConfig as RemoteConfigFeature>::supported_service() {
            let _ = supported_services.push(svc);
        }

        // KNX IP Secure (family 09h, v1) — announced whenever the secure
        // dispatch path is compiled in (03/08/09 §2.6.2.1).
        if <<D::Features as FeatureSet>::IpSecure as super::secure::IpSecureFeature>::ENABLED {
            let _ = supported_services
                .push(substructs::SupportedService { family: substructs::ServiceFamily::Security, version: 1 });
        }

        // ====================================================================
        // Collect endpoints for socket deduplication
        // ====================================================================

        let mut all_endpoints = Vec::<EndpointType, 8>::new();

        // Discovery endpoints (always present). Spec-fixed at the
        // System Setup multicast per 03/02/06 §2.1 / 03/08/02 §4.2
        // — never moves with PID_ROUTING_MULTICAST_ADDRESS.
        let _ = all_endpoints.push(EndpointType::new(SYSTEM_SETUP_MULTICAST_ADDRESS, KNX_PORT));
        let _ = all_endpoints.push(EndpointType::new_any(KNX_PORT));

        // Routing endpoints (empty vec when disabled)
        for ep in <<D::Features as FeatureSet>::Routing as RoutingFeature>::endpoints(self.routing_multicast_addr) {
            let _ = all_endpoints.push(ep);
        }

        // Remote config endpoints (empty vec when disabled)
        for ep in <<D::Features as FeatureSet>::RemoteConfig as RemoteConfigFeature>::endpoints() {
            let _ = all_endpoints.push(ep);
        }

        // ====================================================================
        // Deduplicate endpoints into sockets
        // ====================================================================

        let mut socket_descriptors = Vec::<SocketDescriptor, MAX_SOCKETS>::new();

        for endpoint in &all_endpoints {
            let port = endpoint.port();
            let existing_idx = socket_descriptors.iter().position(|desc| desc.port() == port);

            if let Some(idx) = existing_idx {
                if endpoint.is_multicast() {
                    let _ = socket_descriptors[idx].add_multicast_group(endpoint.address());
                }
                if endpoint.is_broadcast() {
                    socket_descriptors[idx].enable_broadcast();
                }
            } else {
                let bind_addr = EndpointType::new(Ipv4Addr::UNSPECIFIED, port);
                let mut desc = SocketDescriptor::new(bind_addr);

                if endpoint.is_multicast() {
                    let _ = desc.add_multicast_group(endpoint.address());
                }
                if endpoint.is_broadcast() {
                    desc.enable_broadcast();
                }

                let _ = socket_descriptors.push(desc);
            }
        }

        // Build socket-index lists for each feature's server. A server
        // "owns" the sockets whose ports match its registered endpoints.
        // Discovery is special — it answers on *every* KNX_PORT socket
        // regardless of multicast address, so we collect by port directly
        // instead of going through endpoints.
        let discovery_socket_indices = {
            let mut indices = Vec::<usize, 4>::new();
            for desc_idx in 0..socket_descriptors.len() {
                if socket_descriptors[desc_idx].port() == KNX_PORT && !indices.contains(&desc_idx) {
                    let _ = indices.push(desc_idx);
                }
            }
            indices
        };

        let routing_socket_indices = collect_socket_indices_for(
            &<<D::Features as FeatureSet>::Routing as RoutingFeature>::endpoints(self.routing_multicast_addr),
            &socket_descriptors,
        );

        let remote_config_socket_indices = collect_socket_indices_for(
            &<<D::Features as FeatureSet>::RemoteConfig as RemoteConfigFeature>::endpoints(),
            &socket_descriptors,
        );

        info!("KnxNetIp builder: {} unique socket(s)", socket_descriptors.len());

        let interface_addr = self.local_addr;

        // ====================================================================
        // UDP manager — owns sockets and their descriptors
        // ====================================================================

        let mut udp_manager = UdpManager::<D::Transport, MAX_SOCKETS>::new(interface_addr, socket_descriptors);
        udp_manager.bind_all(&self.socket_ctx, self.interface_name, interface_addr);

        // ====================================================================
        // Create typed servers (zero-size when feature is disabled)
        // ====================================================================

        let control_hpai = substructs::HPAI::ipv4_udp(*self.control_endpoint.ip(), self.control_endpoint.port());
        let discovery = services::DiscoveryServer::new(control_hpai, supported_services);

        let routing = <<D::Features as FeatureSet>::Routing as RoutingFeature>::create_server(
            self.routing_multicast_addr,
            KNX_PORT,
        );
        let remote_config = <<D::Features as FeatureSet>::RemoteConfig as RemoteConfigFeature>::create_server();

        // ====================================================================
        // Connection manager — handler type selected by TunnelingFeature
        // ====================================================================

        let handlers = <<D::Features as FeatureSet>::Tunneling as TunnelingFeature>::build_handlers(
            context,
            cemi_ll.event_sender,
            resources.tunneling_resources(),
        );
        let connection_manager = connections::ConnectionManager::new(handlers);

        // ====================================================================
        // TCP manager — `Manager` associated type on `TcpFeature` is
        // `TcpManager<...>` for `WithTcp` and the zero-sized
        // `NoTcpManager` for `NoTcp`. The bind call also goes through
        // the trait so it folds to a no-op in the disabled case.
        // ====================================================================

        let mut tcp_manager = <<D::Features as FeatureSet>::Tcp as TcpFeature>::new::<
            D::Transport,
            MAX_TCP_STREAMS,
            MAX_CHANNELS,
            TCP_BUF_SZ,
        >();

        if <D::Features as FeatureSet>::Tcp::ENABLED {
            let tcp_options =
                TcpListenerOptions { bind_addr: self.control_endpoint, interface: Some(self.interface_name) };
            <<D::Features as FeatureSet>::Tcp as TcpFeature>::bind(&mut tcp_manager, &self.socket_ctx, tcp_options);
            info!("TCP listener bound on {} (interface {})", self.control_endpoint, self.interface_name);
        }

        KnxNetIp {
            resources,
            udp_manager,
            discovery,
            discovery_socket_indices,
            routing,
            routing_socket_indices,
            remote_config,
            remote_config_socket_indices,
            ind_tx,
            conf_tx,
            retry_queue: heapless::Deque::new(),
            local_tunnel_frames: Default::default(),
            connection_manager,
            context,
            cemi_response_receiver: cemi_ll.response_receiver,
            tcp_manager,
            subnet_link,
            interface_addr,
            secure_sessions: super::secure::SessionPool::new(),
            mc_timer: Default::default(),
        }
    }
}

// ============================================================================
// LinkLayerBuilder integration
// ============================================================================

impl<
    D: KnxNetIpDefinition + 'static,
    const MAX_SOCKETS: usize,
    const MAX_TCP_STREAMS: usize,
    const MAX_CHANNELS: usize,
    const TUNNEL_CAPACITY: usize,
    const MAX_CONNECTIONS: usize,
    const TCP_BUF_SZ: usize,
> LinkLayerBuilderBase
    for KnxNetIpBuilder<D, MAX_SOCKETS, MAX_TCP_STREAMS, MAX_CHANNELS, TUNNEL_CAPACITY, MAX_CONNECTIONS, TCP_BUF_SZ>
{
    const REQUIRES_MC_TIMER: bool = <<D::Features as FeatureSet>::Routing as RoutingFeature>::ENABLED
        && <<D::Features as FeatureSet>::IpSecure as IpSecureFeature>::ENABLED;

    /// The largest frame a pool buffer receives is a connection-oriented
    /// one (tunnelling or device management over TCP): KNXnet/IP header and
    /// connection header in front of the cEMI frame, all inside a
    /// SECURE_WRAPPER when IP Secure is on. The TCP reader and the secure
    /// scratch paths copy those frames into pool buffers whole.
    const WIRE_FRAME_OVERHEAD: usize = KNXNETIP_HEADER_SIZE
        + CONNECTION_HEADER_SIZE
        + if <<D::Features as FeatureSet>::IpSecure as IpSecureFeature>::ENABLED {
            super::secure::SECURE_WRAPPER_OVERHEAD
        } else {
            0
        };

    const ANSWERS_DOMAIN_ADDRESS_SERIAL_NUMBER_READ: bool = false;

    type Resources = KnxNetIpResources<D::Features>;
    type LLEndpoints<'a> = CemiTransportLayerEndpoints<'a>;

    fn create_resources(&self) -> Self::Resources {
        KnxNetIpResources::new()
    }
}

impl<
    D: KnxNetIpDefinition + 'static,
    const MAX_SOCKETS: usize,
    const MAX_TCP_STREAMS: usize,
    const MAX_CHANNELS: usize,
    const TUNNEL_CAPACITY: usize,
    const MAX_CONNECTIONS: usize,
    const TCP_BUF_SZ: usize,
> LinkLayerCapabilities
    for KnxNetIpBuilder<D, MAX_SOCKETS, MAX_TCP_STREAMS, MAX_CHANNELS, TUNNEL_CAPACITY, MAX_CONNECTIONS, TCP_BUF_SZ>
{
    const KNXNETIP_DEVICE_CAPABILITIES: u16 = <D::Features as FeatureSet>::KNXNETIP_DEVICE_CAPABILITIES;
}

impl<
    CTX: KnxNetIpContext,
    D: KnxNetIpDefinition + 'static,
    const MAX_SOCKETS: usize,
    const MAX_TCP_STREAMS: usize,
    const MAX_CHANNELS: usize,
    const TUNNEL_CAPACITY: usize,
    const MAX_CONNECTIONS: usize,
    const TCP_BUF_SZ: usize,
> LinkLayerBuilder<CTX>
    for KnxNetIpBuilder<D, MAX_SOCKETS, MAX_TCP_STREAMS, MAX_CHANNELS, TUNNEL_CAPACITY, MAX_CONNECTIONS, TCP_BUF_SZ>
where
    for<'x> <<D::Features as FeatureSet>::Tunneling as TunnelingFeature>::Tunnel:
        connections::TunnelingConnectedHandler<&'x CTX, TUNNEL_CAPACITY>,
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
        let mut link_layer = self.build(resources, context, ll_endpoints, ind_tx, conf_tx, NoSubnetLink);
        link_layer.run(req_rx).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::buffers::{DEFAULT_HEADROOM, FRAME_OVERHEAD, TPCI_LEN, buffer_size_for_apdu, buffer_size_for_link};
    use zweidraehte_proto::messages::apdu::limits::MAX_APDU_LENGTH_EXTENDED;

    /// ETS reads PID 56 = 254 and then writes the application with 249-byte
    /// `MemoryExtended_Write`s: TPCI/APCI (2) + count (1) + address (3) +
    /// 249 data = a 255-octet TPDU. Over KNXnet/IP device management on TCP
    /// that is a 274-byte frame, 312 inside an IP Secure session; the TCP
    /// reader copies it whole into a pool buffer after the default headroom.
    /// Sized without the TPCI octet and the KNXnet/IP framing, the buffer
    /// held 263 bytes and `set_len` panicked.
    #[test]
    fn largest_ets_frames_fit() {
        let apdu = MAX_APDU_LENGTH_EXTENDED;
        let cemi = FRAME_OVERHEAD + TPCI_LEN + usize::from(apdu);
        assert_eq!(cemi, 264);
        assert_eq!(buffer_size_for_apdu(apdu) - DEFAULT_HEADROOM, cemi, "a bare cEMI frame fits exactly");

        let plain = KNXNETIP_HEADER_SIZE + CONNECTION_HEADER_SIZE;
        assert_eq!(plain + cemi, 274, "the frame from the ETS capture");
        assert!(buffer_size_for_link(apdu, plain) - DEFAULT_HEADROOM >= 274);

        let secure = plain + super::super::secure::SECURE_WRAPPER_OVERHEAD;
        assert!(buffer_size_for_link(apdu, secure) - DEFAULT_HEADROOM >= 274 + 38);
    }
}
