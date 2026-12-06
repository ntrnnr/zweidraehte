//! Object Size Probe Device Definition
//!
//! A KNX/IP device whose only purpose is to find out how a configuration
//! tool encodes group objects wider than the 14 octets of the original
//! group object table. Its objects span every interesting point of the
//! value field types (03/05/01 Table 88):
//!
//! | Object | Width    | Value field type |
//! |--------|----------|------------------|
//! | 0      | 1 bit    | 0                |
//! | 1      | 14 octets| 14               |
//! | 2      | 15 octets| 21               |
//! | 3      | 20 octets| 26               |
//! | 4      | 31 octets| 37               |
//! | 5      | 50 octets| 56               |
//!
//! The firmware logs the object table it receives, so a download shows
//! directly which type code each object got. Objects of 15 to 49 octets
//! are the suspects: a tool may write type 0 (1 bit) for them.
//!
//! No datapoint type is wider than 14 octets, so the wide objects carry
//! raw payloads ([`RawOctets`]) and declare no datapoint type at all.
//!
//! # Mask Version
//!
//! `SystemBKnxIp` (57B0): System B is the only family whose object table
//! has codes past 14, and KNX/IP lets the probe run on a Linux host.

use zweidraehte_device::NoParams;
use zweidraehte_ets_model::ets_com_objects;
use zweidraehte_proto::device::{DeviceDescriptor, MaskVersion};
use zweidraehte_proto::dpt::{DPT_Switch, DatapointType, PropertyData};

// ============================================================================
// Device Identity
// ============================================================================

/// Object size probe metadata.
#[derive(Debug, Clone, Copy)]
pub struct ObjectSizeProbeDevice;

impl ObjectSizeProbeDevice {
    pub const MANUFACTURER_ID: u16 = 0x00FA;
    /// Hardware type — also the knxprod hardware serial number
    /// ([`SERIAL_NUMBER`]).
    pub const HARDWARE_TYPE: [u8; 6] = [0x00, 0xFA, 0x00, 0x00, 0x00, 0x20];
    pub const APPLICATION_ID: u16 = 0x2000;
    pub const APPLICATION_VERSION: u8 = 0x01;
    pub const MAX_ADDRESS_TABLE_ENTRIES: u16 = 16;
    pub const MAX_ASSOCIATION_TABLE_ENTRIES: u16 = 16;
    pub const MAX_COM_OBJECTS: u16 = 6;
    pub const PEI_TYPE: u8 = 0;

    pub const fn device_descriptor() -> DeviceDescriptor {
        DeviceDescriptor {
            mask_version: MaskVersion::SystemBKnxIp,
            manufacturer_id: Self::MANUFACTURER_ID,
            hardware_type: Self::HARDWARE_TYPE,
            application_id: Self::APPLICATION_ID,
            application_version: Self::APPLICATION_VERSION,
            max_address_table_entries: Self::MAX_ADDRESS_TABLE_ENTRIES,
            max_association_table_entries: Self::MAX_ASSOCIATION_TABLE_ENTRIES,
            max_com_objects: Self::MAX_COM_OBJECTS,
            pei_type: Self::PEI_TYPE,
        }
    }
}

/// Device descriptor for the probe (mask version 57B0, KNX/IP).
pub const DEVICE_DESCRIPTOR: DeviceDescriptor = ObjectSizeProbeDevice::device_descriptor();

/// Serial number of the probe hardware — the same identifier the device
/// reports as `PID_HARDWARE_TYPE`.
pub const SERIAL_NUMBER: [u8; 6] = ObjectSizeProbeDevice::HARDWARE_TYPE;

// ============================================================================
// Parameters (none)
// ============================================================================

/// The probe has no parameters: the object table is all it is about.
pub type ObjectSizeProbeParams = NoParams;

// ============================================================================
// Communication Objects
// ============================================================================

/// A raw value of `N` octets. DPT main number 0 names no datapoint type,
/// so the generator writes the object's size and nothing else.
pub type RawOctets<const N: usize> = DatapointType<PropertyData<[u8; N], 0, N>, 0, 0>;

/// One object per width of interest; every object can be written, read
/// and sent, so either direction can be tried once the table is loaded.
#[ets_com_objects(runtime_cfg = "full")]
pub struct ObjectSizeProbeComObjects {
    /// Control: a 1-bit object, type code 0 by any reading.
    #[ets(index = 0, display = "1 bit", function = "Control", flags = C | R | W | T | U | LOW)]
    pub bit: DPT_Switch,

    /// The widest object of the original table: type code 14.
    #[ets(index = 1, display = "14 octets", function = "Last original width", flags = C | R | W | T | U | LOW)]
    pub octets14: RawOctets<14>,

    /// The first width past the original table: type code 21.
    #[ets(index = 2, display = "15 octets", function = "First extended width", flags = C | R | W | T | U | LOW)]
    pub octets15: RawOctets<15>,

    /// An extended width: type code 26.
    #[ets(index = 3, display = "20 octets", function = "Extended width", flags = C | R | W | T | U | LOW)]
    pub octets20: RawOctets<20>,

    /// An extended width: type code 37.
    #[ets(index = 4, display = "31 octets", function = "Extended width", flags = C | R | W | T | U | LOW)]
    pub octets31: RawOctets<31>,

    /// The widest size the product data names: type code 56.
    #[ets(index = 5, display = "50 octets", function = "Widest named width", flags = C | R | W | T | U | LOW)]
    pub octets50: RawOctets<50>,
}
