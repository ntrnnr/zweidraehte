//! Bus endpoint selection, independent of argument parsing and key acquisition.

use std::net::SocketAddrV4;

use crate::connector::{
    DeviceManagementConnector, DeviceManagementTarget, IpRoutingConnector, IpSecureTunnelConnector, IpTunnelConnector,
    RoutingTarget, SecureTunnelTarget,
};
use crate::{BusResult, KnxBus, SecurityStore};

/// A built-in bus endpoint, opened with [`KnxBus::connect`] or
/// [`KnxBusBuilder::connect`](crate::KnxBusBuilder::connect).
///
/// KNX/IP is always available; the USB variant requires the `usb` feature.
/// Custom connectors go through [`KnxBusBuilder::attach`](crate::KnxBusBuilder::attach).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum BusTarget {
    /// A KNX/IP tunneling interface.
    Ip(SocketAddrV4),
    /// KNXnet/IP routing on a multicast group.
    IpRouting(RoutingTarget),
    /// A KNX IP Secure tunnelling interface, through a secure session.
    IpSecureTunnel(SecureTunnelTarget),
    /// A KNXnet/IP device itself, over a device management connection: the
    /// bus is that one device, loaded as the tool's own interface is.
    IpDeviceManagement(DeviceManagementTarget),
    /// A KNX USB interface. Unavailable connectors cannot be selected.
    #[cfg(feature = "usb")]
    Usb(super::UsbSelector),
}

impl BusTarget {
    /// Open this endpoint's connector and start the bus over it.
    pub(crate) async fn open(&self, security: SecurityStore) -> BusResult<KnxBus> {
        // Logging keeps connector selection usable while a TUI owns the terminal.
        match self {
            Self::Ip(addr) => {
                log::info!("Connecting to KNX/IP interface at {addr}...");

                let (connector, info) = IpTunnelConnector::connect(*addr).await?;

                Ok(KnxBus::start(connector, info, security))
            }
            Self::IpSecureTunnel(target) => {
                log::info!(
                    "Connecting to KNX IP Secure interface at {} as user {}...",
                    target.server,
                    target.credentials.user_id
                );

                let (connector, info) = IpSecureTunnelConnector::connect(target.clone()).await?;

                Ok(KnxBus::start(connector, info, security))
            }
            Self::IpDeviceManagement(target) => {
                log::info!("Connecting to the KNXnet/IP device at {} for device management...", target.server());

                let (connector, info) = DeviceManagementConnector::connect(target.clone()).await?;

                Ok(KnxBus::start(connector, info, security))
            }
            Self::IpRouting(target) => {
                log::info!("Joining KNXnet/IP routing on {} as {}...", target.group, target.address);

                let (connector, info) = IpRoutingConnector::connect(*target).await?;

                Ok(KnxBus::start(connector, info, security))
            }
            #[cfg(feature = "usb")]
            Self::Usb(selector) => {
                log::info!("Connecting to KNX USB interface ({selector:?})...");

                let (connector, info) = super::UsbConnector::connect(selector).await?;

                Ok(KnxBus::start(connector, info, security))
            }
        }
    }
}
