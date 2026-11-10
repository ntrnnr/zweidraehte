//! KNX-RF DUT stack definitions: the shipping RF light switch, plain and
//! Data Secure, on the IPC link layer.
//!
//! Unlike the TP1 conformance DUTs, which compose their stacks by hand to
//! carry the certification fixtures, these are the high-level System B RF
//! profiles ([`Rf`] and [`SecureRf`]) over the light-switch application the
//! STM32 KNX-RF firmware boots. Only the hardware integration differs: the
//! radio is [`IpcLinkLayerBuilder<Rf>`](IpcLinkLayerBuilder), which hands
//! CRC-stripped RF telegrams through the device stack's own RF framing, and
//! the stores live in the runner's shared memory.
//!
//! The configuration runner downloads these DUTs from zero: the device
//! boots in the factory RF Domain Address `000000000000` at 15.15.255, so a
//! client on a configured domain reaches it only by system broadcast until
//! the load writes the project's domain.

use devices::light_switch::comm_objs::LightSwitchComObjects;
use devices::light_switch::{DEVICE_DESCRIPTOR_RF, DEVICE_DESCRIPTOR_RF_SECURE, LightSwitchParams};
use zweidraehte_device::DeviceDefinition;
use zweidraehte_device::bcus::system_b::{Rf, SecureRf};
use zweidraehte_device::config::MAX_APDU_LENGTH_RF;
use zweidraehte_device::storage::{StaticIdentity, StaticSecureIdentity};
use zweidraehte_proto::device::DeviceDescriptor;

use super::common::DutStorage;
use super::fixture_common::{DutSecureStorage, GetrandomRng};
use super::link::{IpcLinkLayerBuilder, Rf as RfWire};

/// The plain RF DUT's KNX Serial Number: the light switch's manufacturer,
/// then "RF" and an index.
pub const SERIAL_NUMBER: [u8; 6] = [0x00, 0xFA, 0x52, 0x46, 0x00, 0x01];

/// The secure RF DUT's KNX Serial Number.
pub const SECURE_SERIAL_NUMBER: [u8; 6] = [0x00, 0xFA, 0x52, 0x46, 0x00, 0x02];

/// The plain light switch on KNX-RF (mask 27B0).
pub struct RfLightSwitchDefinition;

impl DeviceDefinition for RfLightSwitchDefinition {
    const DEVICE: &'static DeviceDescriptor = &DEVICE_DESCRIPTOR_RF;
    const MAX_APDU_LENGTH: u16 = MAX_APDU_LENGTH_RF;

    type Params = LightSwitchParams;
    type ComObjects = LightSwitchComObjects;
    type LinkLayer = IpcLinkLayerBuilder<RfWire>;
    type Identity = StaticIdentity;
    type Storage = DutStorage;
}

/// The plain RF DUT stack.
pub type IpcRfLightSwitch = Rf<RfLightSwitchDefinition>;

impl crate::dut::common::ConformanceStack for IpcRfLightSwitch {}

/// The Data Secure light switch on KNX-RF (mask 27B0), with the shared
/// development FDSK.
pub struct RfSecureLightSwitchDefinition;

impl DeviceDefinition for RfSecureLightSwitchDefinition {
    const DEVICE: &'static DeviceDescriptor = &DEVICE_DESCRIPTOR_RF_SECURE;
    // As on the firmware: 42 octets of plaintext after the Data Secure
    // envelope.
    const MAX_APDU_LENGTH: u16 = MAX_APDU_LENGTH_RF;

    type Rng = GetrandomRng;
    type Params = LightSwitchParams;
    type ComObjects = LightSwitchComObjects;
    type LinkLayer = IpcLinkLayerBuilder<RfWire>;
    type Identity = StaticSecureIdentity;
    type Storage = DutSecureStorage;
}

/// The Data Secure RF DUT stack.
pub type IpcRfSecureLightSwitch = SecureRf<RfSecureLightSwitchDefinition>;

impl crate::dut::common::ConformanceStack for IpcRfSecureLightSwitch {}
