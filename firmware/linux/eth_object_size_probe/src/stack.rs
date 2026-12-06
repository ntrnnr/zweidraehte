//! Stack definition for the Linux-hosted object size probe.
//!
//! Binds the transport-agnostic [`devices::object_size_probe`] definition to
//! KNX/IP over the Linux socket stack, with the read-only
//! [`LinuxIpPlatform`] reporting the host's network configuration. The
//! wiring is the light switch's (`linux/eth_light_switch`) without its
//! application hooks: the probe has no behaviour of its own.

use devices::object_size_probe::{DEVICE_DESCRIPTOR, ObjectSizeProbeComObjects, ObjectSizeProbeParams};
use zweidraehte_device::bcus::system_b::Ip;
use zweidraehte_device::layers::linklayers::knxip::{KnxNetIpBuilder, KnxNetIpDefinition, features::KnxIpDeviceTcp};
use zweidraehte_device::prelude::*;
use zweidraehte_device::storage::ConfigStorage;
use zweidraehte_platform::{LinuxIpPlatform, LinuxIpTransport};

use support::storage::LinuxConfigNv;

#[derive(Debug, Clone, Copy)]
pub struct LinuxEthObjectSizeProbeDefinition;

pub type LinuxEthObjectSizeProbe = Ip<LinuxEthObjectSizeProbeDefinition>;

/// On-stack config store: the write-through config file wrapped in the
/// framework's [`ConfigStorage`] composite, as on the light switch.
pub type ProbeStorage = ConfigStorage<LinuxConfigNv>;

// Routing + remote config + TCP, no tunnelling: the one TCP connection
// carries the Device Management connection a tool opens for the download.
impl KnxNetIpDefinition for LinuxEthObjectSizeProbeDefinition {
    type Transport = LinuxIpTransport;
    type Features = KnxIpDeviceTcp;
}

impl DeviceDefinition for LinuxEthObjectSizeProbeDefinition {
    const DEVICE: &'static DeviceDescriptor = &DEVICE_DESCRIPTOR;

    type Platform = LinuxIpPlatform;
    type Params = ObjectSizeProbeParams;
    type ComObjects = ObjectSizeProbeComObjects;
    type LinkLayer = KnxNetIpBuilder<LinuxEthObjectSizeProbe>;
    type Storage = ProbeStorage;
}
