//! KNX/IP DUT stack definition: the shipping secure IP light switch on the
//! IPC channel.
//!
//! The System B secure KNX/IP profile ([`SecureIp`]) over the light-switch
//! application, with the device stack's own KNXnet/IP link layer. Its
//! routing is plain (routing and remote configuration over UDP): the DUT
//! exercises KNX Data Secure on KNX/IP, not KNX IP Secure. Only the network
//! is replaced: [`IpcIpTransport`] carries its datagrams over the IPC channel
//! and keeps track of the multicast groups it joins.
//!
//! Data Secure is what lets a load reach the factory-fresh device at all.
//! The device boots at 15.15.255 on the default routing multicast address
//! `224.0.23.12`, while the runner's router stands on the project's routing
//! multicast address. A load finds a secure-capable device by the
//! programming-mode serial-number scan and synchronises with it, both
//! system broadcasts, which reach `224.0.23.12`; it then writes the
//! project's routing multicast address by serial number, and only after
//! that does the device hear the address session. (A plain IP device is
//! found by a domain broadcast, so it is reachable only when the project
//! keeps `224.0.23.12`, and its domain write is not observable.)

use core::net::Ipv4Addr;

use devices::light_switch::comm_objs::LightSwitchComObjects;
use devices::light_switch::{DEVICE_DESCRIPTOR_IP_SECURE, LightSwitchParams};
use zweidraehte_device::DeviceDefinition;
use zweidraehte_device::IpPlatform;
use zweidraehte_device::bcus::system_b::SecureIp;
use zweidraehte_device::layers::linklayers::knxip::{
    KnxNetIpBuilder, KnxNetIpDefinition,
    features::{KnxIpDeviceUdp, KnxIpSecureRoutingTcp},
};
use zweidraehte_device::storage::{SecureRoutingStorage, StaticSecureIdentity};
use zweidraehte_platform::{IpConfig, LinuxIpTransport, NetworkConfig};
use zweidraehte_proto::device::DeviceDescriptor;

use super::common::DutConfig;
use super::fixture_common::{DutSecureStorage, GetrandomRng, ShmSiatStore};
use super::ip_secure_stack::{DutMcTimer, LoopbackIpPlatform};
use super::ip_transport::IpcIpTransport;

/// The KNX/IP DUT's KNX Serial Number.
pub const SERIAL_NUMBER: [u8; 6] = [0x00, 0xFA, 0x49, 0x50, 0x00, 0x01];

/// The address of the DUT's network interface (documentation range).
pub const INTERFACE_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);

/// The DUT's MAC address, locally administered.
pub const MAC_ADDRESS: [u8; 6] = [0x02, 0x00, 0x00, 0xFA, 0x57, 0xB0];

/// The secure light switch on KNX/IP (mask 57B0), with plain routing.
#[derive(Debug, Clone, Copy)]
pub struct IpSecureLightSwitchDefinition;

impl KnxNetIpDefinition for IpSecureLightSwitchDefinition {
    type Transport = IpcIpTransport;
    type Features = KnxIpDeviceUdp;
}

impl DeviceDefinition for IpSecureLightSwitchDefinition {
    const DEVICE: &'static DeviceDescriptor = &DEVICE_DESCRIPTOR_IP_SECURE;

    type Rng = GetrandomRng;
    type Platform = IpcIpPlatform;
    type Params = LightSwitchParams;
    type ComObjects = LightSwitchComObjects;
    type LinkLayer = KnxNetIpBuilder<IpcIpSecureLightSwitch>;
    type Identity = StaticSecureIdentity;
    type Storage = DutSecureStorage;
}

/// The KNX/IP DUT stack.
pub type IpcIpSecureLightSwitch = SecureIp<IpSecureLightSwitchDefinition>;

impl crate::dut::common::ConformanceStack for IpcIpSecureLightSwitch {}

/// The DUT's network: a fixed address on [`INTERFACE_ADDRESS`]. An IP
/// configuration the tool writes is stored but not applied, since the
/// network is the IPC channel.
#[derive(Debug, Clone, Default)]
pub struct IpcIpPlatform;

impl IpPlatform for IpcIpPlatform {
    fn current_ip_address(&self) -> Ipv4Addr {
        INTERFACE_ADDRESS
    }

    fn current_subnet_mask(&self) -> Ipv4Addr {
        Ipv4Addr::new(255, 255, 255, 0)
    }

    fn current_default_gateway(&self) -> Ipv4Addr {
        Ipv4Addr::UNSPECIFIED
    }

    fn mac_address(&self) -> [u8; 6] {
        MAC_ADDRESS
    }

    fn current_ip_assignment_method(&self) -> u8 {
        0x01 // manual
    }

    fn ip_capabilities(&self) -> u8 {
        0x01
    }
}

impl NetworkConfig for IpcIpPlatform {
    type Error = core::convert::Infallible;

    fn apply_ip_config(&self, _config: &IpConfig) -> Result<(), Self::Error> {
        Ok(())
    }
}

// ============================================================================
// The same device on loopback sockets
// ============================================================================
//
// The configuration runner's router is the only peer of the IPC device. A
// client that opens its own sockets, as a device management connection does,
// needs a device that has sockets too.

/// The secure light switch on real loopback sockets, for the client tests.
#[derive(Debug, Clone, Copy)]
pub struct LoopbackLightSwitchDefinition;

impl KnxNetIpDefinition for LoopbackLightSwitchDefinition {
    type Transport = LinuxIpTransport;
    // Only TCP listens on the port the harness picks (UDP is always on 3671,
    // which another program on this computer may have), and device management
    // over TCP wants a KNX IP Secure session.
    type Features = KnxIpSecureRoutingTcp<1>;
}

impl DeviceDefinition for LoopbackLightSwitchDefinition {
    const DEVICE: &'static DeviceDescriptor = &DEVICE_DESCRIPTOR_IP_SECURE;

    type Rng = GetrandomRng;
    type Platform = LoopbackIpPlatform;
    type Params = LightSwitchParams;
    type ComObjects = LightSwitchComObjects;
    type LinkLayer = KnxNetIpBuilder<LoopbackLightSwitch>;
    type Identity = StaticSecureIdentity;
    type Storage = LoopbackStorage;
}

/// The stores of the secure device, with the timer watermark that KNX IP
/// Secure asks of a device with routing.
pub type LoopbackStorage = SecureRoutingStorage<DutConfig, ShmSiatStore, DutMcTimer>;

/// The loopback DUT stack.
pub type LoopbackLightSwitch = SecureIp<LoopbackLightSwitchDefinition>;
