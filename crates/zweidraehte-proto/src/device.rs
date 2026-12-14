//! KNX device identification types.
//!
//! Protocol-level types for identifying KNX devices: mask versions,
//! mask families, and device descriptors. Used by both device stacks
//! and client implementations.

// ============================================================================
// Mask Version / Mask Family
// ============================================================================

/// KNX mask family — groups mask versions by BCU architecture.
///
/// Different families have different memory models, load procedures,
/// and feature sets. The product generator and the client use it; the
/// device stacks do not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaskFamily {
    /// BCU1 / System 1 masks (0010–0013, 1011–1013)
    /// - Fully memory-mapped management: no interface objects, no
    ///   properties, no load state machines
    /// - DefaultProcedure load style (the mask's own template applies)
    /// - ComObject indices start at 0
    Bcu1,
    /// BCU2 / System 2 masks (0020, 0021, 0025)
    /// - Absolute memory segments, property-mapped load state
    ///   machines 1–3 (address / association / application)
    /// - ProductProcedure load style
    /// - ComObject indices start at 0
    Bcu2,
    /// System 7 masks (0701, 0705, 2705, 5705)
    /// - Absolute memory segments
    /// - ProductProcedure load style
    /// - ComObject indices start at 0
    System7,
    /// System B masks (07B0, 27B0, 57B0)
    /// - Relative memory segments with load state machines
    /// - MergedProcedure load style
    /// - ComObject indices start at 1
    /// - Generates address/association tables
    SystemB,
    /// Legacy coupler/router profiles (0912: Coupler 1.2, 091A: KNXnet/IP Router).
    /// This is a project grouping, not a KNX profile collection name.
    /// - Absolute memory segments
    /// - DefaultProcedure load style
    /// - No ComObject table
    CouplerLegacy,
    /// Coupler Model 2.0 masks (0920, 2920).
    /// TODO: Verify the 0920 assignment; the local spec only lists 2920 as standardized.
    /// - Absolute memory segments
    /// - MergedProcedure load style
    /// - No ComObject table
    CouplerModel2,
}

impl MaskFamily {
    /// Determine mask family from a raw mask version value.
    ///
    /// Returns `None` for masks outside the known families. The family
    /// decides load procedures, table formats and object numbering, so a
    /// caller that needs one must refuse an unknown mask rather than guess
    /// from its digits.
    pub fn from_mask_version(mask: u16) -> Option<Self> {
        match mask {
            0x0010..=0x0013 | 0x1011..=0x1013 => Some(MaskFamily::Bcu1),
            0x0020 | 0x0021 | 0x0025 => Some(MaskFamily::Bcu2),
            0x0701 | 0x0705 | 0x2705 | 0x5705 | 0x0700 => Some(MaskFamily::System7),
            0x07B0 | 0x17B0 | 0x27B0 | 0x57B0 => Some(MaskFamily::SystemB),
            0x0912 | 0x091A => Some(MaskFamily::CouplerLegacy),
            0x0920 | 0x2920 => Some(MaskFamily::CouplerModel2),
            _ => None,
        }
    }
}

create_protocol_enum!(
    /// KNX Device Descriptor Type 0 / Mask Version.
    ///
    /// Identifies the BCU type and communication medium of a device.
    /// The high nibble encodes the medium (0 = TP1, 1 = PL110, 2 = RF,
    /// 5 = KNX/IP), and the lower 12 bits encode the BCU model.
    ///
    /// # Variants
    ///
    /// - `Bcu1Tp1` (0x0012) — BCU1 TP1
    /// - `Bcu2Tp1` (0x0021) — BCU2 TP1
    /// - `System7Tp1` (0x0705) — System 7 TP1
    /// - `SystemBTp1` (0x07B0) — System B TP1
    /// - `SystemBRf` (0x27B0) — System B KNX-RF
    /// - `SystemBKnxIp` (0x57B0) — System B KNX/IP
    /// - `Other(u16)` — Unknown / unsupported mask version
    #[derive(Copy, Clone, Eq, PartialEq, Hash)]
    pub enum MaskVersion: u16 {
        Bcu1Tp1,            0x0012, "BCU1 TP1 (0012)";
        Bcu2Tp1,            0x0021, "BCU2 TP1 (0021)";
        System7Tp1,         0x0705, "System 7 TP1 (0705)";
        SystemBTp1,         0x07B0, "System B TP1 (07B0)";
        SystemBRf,          0x27B0, "System B RF (27B0)";
        SystemBKnxIp,       0x57B0, "System B KNX/IP (57B0)";
        _, "Unknown mask version (0x{:04X})";
    }
);

impl MaskVersion {
    // The medium queries read the medium type out of the mask version
    // rather than matching the named variants, so that they answer for
    // every mask, including those that only `Other` can hold.

    /// Check if this is a KNX IP device: medium type 5, as on 57B0.
    pub fn is_knxip(&self) -> bool {
        self.medium_type() == 5
    }

    /// Check if this is a TP1 device: medium type 0, as on 0701 or 07B0.
    pub fn is_tp1(&self) -> bool {
        self.medium_type() == 0
    }

    /// Check if this is a KNX-RF device: medium type 2, as on 27B0.
    pub fn is_rf(&self) -> bool {
        self.medium_type() == 2
    }

    /// Get the raw u16 value.
    pub const fn as_u16(&self) -> u16 {
        match self {
            MaskVersion::Bcu1Tp1 => 0x0012,
            MaskVersion::Bcu2Tp1 => 0x0021,
            MaskVersion::System7Tp1 => 0x0705,
            MaskVersion::SystemBTp1 => 0x07B0,
            MaskVersion::SystemBRf => 0x27B0,
            MaskVersion::SystemBKnxIp => 0x57B0,
            MaskVersion::Other(v) => *v,
        }
    }

    /// Get the mask version as bytes (big-endian).
    pub const fn to_bytes(&self) -> [u8; 2] {
        let v = self.as_u16();
        [(v >> 8) as u8, v as u8]
    }

    // A mask version is a device descriptor type 0. Its mask type holds
    // the medium type and the firmware type, its firmware version the
    // version and a subcode, four bits each from the most significant
    // (03/05/01 §4.1.2.1).

    /// The medium type: 0 is TP1, 1 PL110, 2 RF and 5 KNX IP (03/05/01
    /// §4.1.2.2, Table 7).
    pub const fn medium_type(&self) -> u8 {
        (self.as_u16() >> 12) as u8
    }

    /// The firmware type, which tells the kinds of system apart: 9 is a
    /// coupler's (03/05/01 §4.1.2.2, Table 7).
    pub const fn firmware_type(&self) -> u8 {
        ((self.as_u16() >> 8) & 0x0F) as u8
    }

    /// The firmware's version and subcode in one octet: `0x12` is
    /// firmware 1.2.
    pub const fn firmware_version(&self) -> u8 {
        (self.as_u16() & 0xFF) as u8
    }

    /// Derive the mask family from this mask version; `None` if unknown.
    pub fn family(&self) -> Option<MaskFamily> {
        MaskFamily::from_mask_version(self.as_u16())
    }
}

// ============================================================================
// Device Descriptor
// ============================================================================

/// Device descriptor containing firmware/application-level metadata.
///
/// This struct consolidates the **compile-time** information that identifies
/// the firmware/application, NOT individual device instances. This is what
/// gets exported to ETS product definitions.
///
/// # What Goes Here vs. Runtime State
///
/// **DeviceDescriptor (compile-time, per-firmware):**
/// - Mask version, manufacturer ID, hardware type
/// - Application program ID and version
/// - Table capacities (max sizes)
///
/// **Runtime State (per-device instance):**
/// - Serial number (factory-programmed, unique per device)
/// - Individual address (ETS-configured)
/// - Device name/description (ETS-configured)
///
/// # Fields
///
/// ## Hardware/Firmware Identification
/// - `mask_version`: Device Descriptor Type 0 (see [`MaskVersion`])
/// - `manufacturer_id`: KNX manufacturer ID (assigned by KNX Association)
/// - `hardware_type`: 6-byte hardware type identifier
///
/// ## Application Program
/// - `application_id`: Application program identifier (2 bytes)
/// - `application_version`: Application program version (1 byte)
///
/// ## Table Capacities
/// - `max_address_table_entries`: Maximum group addresses
/// - `max_association_table_entries`: Maximum associations
/// - `max_com_objects`: Maximum communication objects
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceDescriptor {
    // ========================================================================
    // Hardware/Firmware Identification
    // ========================================================================
    /// Device Descriptor Type 0 / Mask Version.
    ///
    /// See [`MaskVersion`] for known variants.
    pub mask_version: MaskVersion,

    /// KNX Manufacturer ID.
    ///
    /// Assigned by the KNX Association. This identifies who made the firmware.
    /// Note: This is also used as the first 2 bytes of any device's serial number.
    pub manufacturer_id: u16,

    /// Hardware type identifier (6 bytes).
    ///
    /// Identifies the hardware platform/revision.
    pub hardware_type: [u8; 6],

    // ========================================================================
    // Application Program Identification
    // ========================================================================
    /// Application program identifier (2 bytes).
    ///
    /// Together with manufacturer_id and application_version, this uniquely
    /// identifies the application program in ETS.
    pub application_id: u16,

    /// Application program version (1 byte).
    ///
    /// Incremented when the application program changes.
    pub application_version: u8,

    // ========================================================================
    // Table Capacities
    // ========================================================================
    /// Maximum number of entries in the address table.
    ///
    /// This determines how many group addresses the device can handle.
    pub max_address_table_entries: u16,

    /// Maximum number of entries in the association table.
    ///
    /// This determines how many group address to communication object
    /// mappings the device supports.
    pub max_association_table_entries: u16,

    /// Maximum number of communication objects.
    ///
    /// This should match the number of objects defined in the application.
    pub max_com_objects: u16,

    /// PEI type (Physical External Interface) the factory application
    /// requires — its Application Program PID_PEI_TYPE.
    ///
    /// The application only runs when this matches the connected PEI type
    /// (03/06/02 §2), which is [`PEI_TYPE_NONE`] on every device without a
    /// PEI, so this is typically 0.
    pub pei_type: u8,
}

/// The connected PEI type of a device without a Physical External Interface
/// (03/05/01 §4.2.16), also "no adapter module" in 03/06/02 §1.
///
/// An application program runs only while the PEI type it requires equals
/// the connected one (03/06/02 §2). No device of this stack has a PEI, so
/// both stacks compare the required type against this constant.
// TODO: a device with a real PEI measures its hardware type cyclically from
//       a resistor (03/06/02 §2); that needs a platform hook, not a constant.
pub const PEI_TYPE_NONE: u8 = 0;

impl DeviceDescriptor {
    /// Create a new device descriptor with the given values.
    // Every argument is a distinct standardized descriptor field. A builder
    // would prevent this constructor from remaining usable in const contexts.
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        mask_version: MaskVersion,
        manufacturer_id: u16,
        hardware_type: [u8; 6],
        application_id: u16,
        application_version: u8,
        max_address_table_entries: u16,
        max_association_table_entries: u16,
        max_com_objects: u16,
        pei_type: u8,
    ) -> Self {
        Self {
            mask_version,
            manufacturer_id,
            hardware_type,
            application_id,
            application_version,
            max_address_table_entries,
            max_association_table_entries,
            max_com_objects,
            pei_type,
        }
    }

    /// Get the program version bytes (5 bytes).
    ///
    /// Format: 2 bytes manufacturer + 2 bytes app ID + 1 byte version.
    /// This matches the PID_PROGRAM_VERSION property format.
    pub const fn program_version(&self) -> [u8; 5] {
        [
            (self.manufacturer_id >> 8) as u8,
            self.manufacturer_id as u8,
            (self.application_id >> 8) as u8,
            self.application_id as u8,
            self.application_version,
        ]
    }

    /// Get the PEI program version bytes (5 bytes).
    ///
    /// For devices without a separate PEI application, this returns a default
    /// version [0x00, 0x00, 0x00, 0x00, 0x00].
    /// The PEI Program Object (Interface Object 5) reports this as PID_PROGRAM_VERSION.
    pub const fn pei_program_version(&self) -> [u8; 5] {
        [0x00, 0x00, 0x00, 0x00, 0x00]
    }

    /// Get the mask version as bytes (big-endian).
    pub const fn mask_version_bytes(&self) -> [u8; 2] {
        self.mask_version.to_bytes()
    }

    /// Check if this is a KNX IP device; see [`MaskVersion::is_knxip`].
    pub fn is_knxip(&self) -> bool {
        self.mask_version.is_knxip()
    }

    /// Check if this is a TP1 device; see [`MaskVersion::is_tp1`].
    pub fn is_tp1(&self) -> bool {
        self.mask_version.is_tp1()
    }

    /// Get the address table size in bytes.
    ///
    /// Format: 2-byte count + 2 bytes per entry.
    pub const fn address_table_size(&self) -> usize {
        2 + (self.max_address_table_entries as usize) * 2
    }

    /// Get the association table size in bytes.
    ///
    /// Format: 2-byte count + 4 bytes per entry (for System B).
    pub const fn association_table_size(&self) -> usize {
        2 + (self.max_association_table_entries as usize) * 4
    }

    /// Get the communication object table size in bytes.
    ///
    /// Format: 2-byte count + 2 bytes per entry.
    pub const fn comm_object_table_size(&self) -> usize {
        2 + (self.max_com_objects as usize) * 2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_versions_map_to_their_families() {
        // BCU1: the TP1 quartet plus the PL110 trio.
        for mask in [0x0010, 0x0011, 0x0012, 0x0013, 0x1011, 0x1012, 0x1013] {
            assert_eq!(MaskFamily::from_mask_version(mask), Some(MaskFamily::Bcu1), "{mask:04X}");
        }
        for mask in [0x0020, 0x0021, 0x0025] {
            assert_eq!(MaskFamily::from_mask_version(mask), Some(MaskFamily::Bcu2), "{mask:04X}");
        }
        for mask in [0x0700, 0x0701, 0x0705, 0x2705, 0x5705] {
            assert_eq!(MaskFamily::from_mask_version(mask), Some(MaskFamily::System7), "{mask:04X}");
        }
        for mask in [0x07B0, 0x17B0, 0x27B0, 0x57B0] {
            assert_eq!(MaskFamily::from_mask_version(mask), Some(MaskFamily::SystemB), "{mask:04X}");
        }
    }

    #[test]
    fn unknown_masks_have_no_family() {
        // Lookalikes of known families must not be guessed into them: an
        // unlisted `xxB0` is not System B, and an unlisted `07xx` (or any
        // other unlisted mask) is not System 7.
        for mask in [0x0000, 0x0300, 0x0706, 0x37B0, 0x5B00, 0xFFFF] {
            assert_eq!(MaskFamily::from_mask_version(mask), None, "{mask:04X}");
        }
        assert_eq!(MaskVersion::Other(0x0300).family(), None);
    }

    #[test]
    fn bcu_mask_version_aliases_round_trip() {
        assert_eq!(MaskVersion::from(0x0012), MaskVersion::Bcu1Tp1);
        assert_eq!(MaskVersion::from(0x0021), MaskVersion::Bcu2Tp1);
        assert_eq!(MaskVersion::Bcu1Tp1.as_u16(), 0x0012);
        assert_eq!(MaskVersion::Bcu2Tp1.as_u16(), 0x0021);
        assert_eq!(MaskVersion::Bcu1Tp1.family(), Some(MaskFamily::Bcu1));
        assert_eq!(MaskVersion::Bcu2Tp1.family(), Some(MaskFamily::Bcu2));
    }

    #[test]
    fn a_mask_version_names_its_medium_whether_or_not_it_has_a_variant() {
        // 0701, 2705 and 5705 have no variant of their own, so they arrive
        // as `Other` and must still be placed on their medium.
        for (mask, tp1, rf, knxip) in [
            (0x0012, true, false, false),
            (0x0701, true, false, false),
            (0x0920, true, false, false),
            (0x1900, false, false, false),
            (0x2705, false, true, false),
            (0x27B0, false, true, false),
            (0x5705, false, false, true),
            (0x57B0, false, false, true),
        ] {
            let mask_version = MaskVersion::from(mask);
            assert_eq!(
                (mask_version.is_tp1(), mask_version.is_rf(), mask_version.is_knxip()),
                (tp1, rf, knxip),
                "{mask:04X}"
            );
        }
    }

    #[test]
    fn a_mask_version_has_the_parts_of_its_descriptor() {
        // Medium type, firmware type, firmware version and subcode, as
        // 03/05/01 §4.1.2.2 (Table 7) lists them for these masks.
        for (mask, medium, firmware_type, firmware_version) in [
            (0x0012, 0x0, 0x0, 0x12),
            (0x0705, 0x0, 0x7, 0x05),
            (0x07B0, 0x0, 0x7, 0xB0),
            (0x091A, 0x0, 0x9, 0x1A),
            (0x1900, 0x1, 0x9, 0x00),
            (0x27B0, 0x2, 0x7, 0xB0),
            (0x57B0, 0x5, 0x7, 0xB0),
        ] {
            let mask_version = MaskVersion::from(mask);

            assert_eq!(mask_version.medium_type(), medium, "{mask:04X} medium type");
            assert_eq!(mask_version.firmware_type(), firmware_type, "{mask:04X} firmware type");
            assert_eq!(mask_version.firmware_version(), firmware_version, "{mask:04X} firmware version");
        }
    }
}
