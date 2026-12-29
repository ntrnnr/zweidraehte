//! Pluggable bus connectors.
//!
//! A connector is the client's access path onto a KNX network: KNX/IP
//! tunneling, KNXnet/IP routing and optional USB, with TPUART/secure
//! variants later. It
//! transports **raw cEMI frames** in both directions — all transport
//! framing (TunnelingRequest wrapping and acknowledgement, USB HID
//! transfer frames and fragmentation) is internal to the connector, as is
//! any local device management needed to bring the interface up (EMI-type
//! negotiation on USB, the MAX_APDU feature query on tunneling).
//!
//! The IP Secure connector runs the same tunnelling state machine over TCP
//! inside a secure session — same trait, same driver.

use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::device::MaskVersion;

use crate::bus::BusResult as Result;

mod capture;
mod discovery;
mod ip_device_management;
mod ip_routing;
mod ip_secure;
mod ip_tunnel;
mod tap;
mod target;
#[cfg(feature = "usb")]
mod usb;

pub use capture::{CaptureConnection, CaptureMode, Captured};
#[cfg(feature = "usb")]
pub use discovery::search_usb;
pub use discovery::{
    FoundInterface, InterfaceAccess, IpSearch, LocalNetwork, SecuredServices, TunnelCount, ask_server, find_by_serial,
    local_networks, search_ip, search_ip_on,
};
pub use ip_device_management::{DeviceManagementConnector, DeviceManagementTarget};
#[cfg(feature = "keyring")]
pub use ip_routing::KeyringRoutingError;
pub use ip_routing::{IpRoutingConnector, RoutingSecurity, RoutingTarget, SYSTEM_SETUP_MULTICAST_ADDRESS};
#[cfg(feature = "keyring")]
pub use ip_secure::KeyringTunnelError;
pub use ip_secure::{IpSecureTunnelConnector, SecureCredentials, SecureError, SecureTunnelTarget};
pub use ip_tunnel::IpTunnelConnector;
pub use tap::Direction;
pub(crate) use tap::{Tap, Tapped};
pub use target::BusTarget;
#[cfg(feature = "usb")]
pub use usb::{UsbConnector, UsbIdentification, UsbIdentity, UsbSelector, identify_usb, is_usb_in_use};

/// Interface capabilities available after the connector opens.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct ConnectorInfo {
    /// The individual address this bus access sends from (the tunnel's
    /// assigned additional IA, or the USB interface's own address).
    pub assigned_address: IndividualAddress,
    /// The interface-side maximum APDU length. The effective limit towards
    /// a target device is `min(this, device max APDU from PID 56)`.
    pub max_apdu: u16,
    /// The medium of the bus the interface connects to; `None` where the
    /// interface does not say.
    pub medium: Option<BusMedium>,
    /// Whether the bus is reached through KNXnet/IP routing rather than
    /// through an interface.
    pub routing: bool,
    /// The interface's own local device management, where the connector
    /// offers it (a USB interface's cEMI server); `None` for tunnelling
    /// and routing, which carry no local management to the interface.
    pub local: Option<LocalAccess>,
}

/// Identity and capabilities obtained through local device management when the
/// connector opens.
///
/// The interface is a KNX device of its own, with an individual address,
/// a serial number and, on RF, a domain address. A load whose target is
/// the interface writes them through these local services instead of over
/// the bus, where the interface cannot address itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LocalAccess {
    /// Interface serial number from device object PID 11, if available.
    pub serial: Option<[u8; 6]>,
    /// Whether the interface answers a local read of its programming mode
    /// (device object PID 54). Only then can a search for the device in
    /// programming mode tell whether the interface itself is that device.
    pub programming_mode_readable: bool,
    /// The device's own address where the connection is to the device
    /// itself (KNXnet/IP device management) rather than to a bus behind
    /// it. The connection's assigned address is then only a stand-in for
    /// the tool's, which no frame carries.
    pub direct: Option<IndividualAddress>,
}

impl LocalAccess {
    pub fn new(serial: Option<[u8; 6]>, programming_mode_readable: bool) -> Self {
        Self { serial, programming_mode_readable, direct: None }
    }

    /// Local access over a connection to the device at `address` itself.
    pub fn direct(mut self, address: IndividualAddress) -> Self {
        self.direct = Some(address);
        self
    }
}

impl ConnectorInfo {
    pub fn new(assigned_address: IndividualAddress, max_apdu: u16) -> Self {
        Self { assigned_address, max_apdu, medium: None, routing: false, local: None }
    }

    pub fn with_local(mut self, local: Option<LocalAccess>) -> Self {
        self.local = local;
        self
    }

    pub fn with_medium(mut self, medium: Option<BusMedium>) -> Self {
        self.medium = medium;
        self
    }

    pub fn with_routing(mut self, routing: bool) -> Self {
        self.routing = routing;
        self
    }
}

/// The medium of the bus an interface connects to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BusMedium {
    Tp1,
    Pl110,
    Rf,
    Ip,
}

impl BusMedium {
    /// The medium type of a device descriptor type 0 (the mask version),
    /// as USB and tunnelling interfaces report it for their bus side.
    /// Obsolete and unknown media are `None`.
    pub fn from_mask_version(mask_version: u16) -> Option<Self> {
        match MaskVersion::from(mask_version).medium_type() {
            0 => Some(Self::Tp1),
            1 => Some(Self::Pl110),
            2 => Some(Self::Rf),
            5 => Some(Self::Ip),
            _ => None,
        }
    }
}

/// A bus access transporting raw cEMI frames.
///
/// `recv_cemi` doubles as the connector's service loop: connectors with
/// background protocol duties (tunnel heartbeat, ACK timers) run them
/// while the driver awaits the next frame, so the driver must keep a
/// `recv_cemi` call pending whenever it is otherwise idle. Both `send_cemi`
/// and `recv_cemi` service those duties, so no separate pump is needed.
/// The methods return explicit `impl Future + Send` (instead of `async
/// fn`) so the bus task driving a connector can itself be spawned on a
/// multi-threaded executor.
pub trait KnxConnector: Send + 'static {
    /// Send one cEMI frame to the bus. Resolves once the interface has
    /// accepted it (e.g. the TunnelingAck arrived), not when any bus-side
    /// confirmation does — those come back through `recv_cemi` as
    /// L_Data.con frames.
    fn send_cemi(&mut self, cemi: &[u8]) -> impl Future<Output = Result<()>> + Send;

    /// Receive the next cEMI frame from the bus (L_Data.ind / L_Data.con).
    ///
    /// Cancel-safe: dropping the future loses no frames.
    fn recv_cemi(&mut self) -> impl Future<Output = Result<Vec<u8>>> + Send;

    /// Close the bus access gracefully.
    fn close(&mut self) -> impl Future<Output = Result<()>> + Send;
}
