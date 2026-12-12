//! What the engine knows about a device family beyond its Master Data.
//!
//! Master Data describes a mask by its resources, features and procedures,
//! and [`DeviceProfile`](super::DeviceProfile) reads those. It leaves out
//! behaviour that every device of a family shares and no element states:
//! whether the family has interface objects at all, how much memory one
//! service may carry, which objects it numbers without declaring them.
//!
//! This module states each such rule once, as a fact of a [`Family`]. It is
//! the only place that looks into the digits of a mask version. The tasks
//! ask the profile for a fact; none asks which family a device belongs to,
//! so none can grow a branch per family.
//!
//! A new rule becomes a field of [`Family`]. Its doc comment says what the
//! engine does with the fact, the families that deviate from
//! [`Family::COMMON`] set it, and the task that needs it reads it through
//! the profile.
//!
//! TODO: most facts below are known from devices and cite no KNX document.
//! Add the section to each as it is found.

use super::schema::ManagementModel;

// ================================================================================
// The parts of a mask version
// ================================================================================

// A mask version is a device descriptor type 0: medium type, firmware
// type, version and subcode, four bits each from the top (03/05/01
// §4.1.2.1). Master Data names the medium and the management model, so the
// engine reads only two things from the number itself: whether the firmware
// is a coupler's, and how far a coupler's firmware has come.

/// The firmware type of line, backbone and media couplers (03/05/01
/// §4.1.2.2, Table 7).
const COUPLER: u16 = 0x9;
/// The medium type of KNX PL110 (03/05/01 §4.1.2.2, Table 7).
const PL110: u16 = 0x1;

const fn medium_type(mask_version: u16) -> u16 {
    mask_version >> 12
}

const fn firmware_type(mask_version: u16) -> u16 {
    (mask_version >> 8) & 0xF
}

/// Version and subcode: `0x12` is firmware 1.2.
const fn firmware_version(mask_version: u16) -> u16 {
    mask_version & 0xFF
}

/// Whether the mask is a coupler's, on any medium and under any management
/// model. The project model has no separate device class.
pub(super) const fn is_coupler(mask_version: u16) -> bool {
    firmware_type(mask_version) == COUPLER
}

/// Whether the mask's medium carries frames longer than a standard one.
/// Power line has none.
pub(super) const fn medium_carries_long_frames(mask_version: u16) -> bool {
    medium_type(mask_version) != PL110
}

// ================================================================================
// What a family is asked
// ================================================================================

/// The facts of a device family that its Master Data does not carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Family {
    /// The family's name, for diagnostics only.
    pub name: &'static str,

    /// Whether the devices have interface objects, and with them the
    /// property services. One without is never asked for a property: not
    /// for the objects it has, its serial number or its APDU length.
    pub interface_objects: bool,

    /// How many of the lowest object indexes name their own object type on
    /// a mask that declares no interface objects. The load controls of such
    /// a mask address its load state machines by these indexes.
    pub implicit_object_types: u8,

    /// Whether one memory service may carry more than 12 octets where the
    /// connection carries long frames.
    pub long_memory_services: bool,

    /// Whether a coupler has a second router object, for its other side.
    pub secondary_router_object: bool,
}

// ================================================================================
// The families
// ================================================================================

impl Family {
    /// What holds unless a family says otherwise: a device that is managed
    /// through interface objects and takes long memory services.
    const COMMON: Self = Self {
        name: "",
        interface_objects: true,
        implicit_object_types: 0,
        long_memory_services: true,
        secondary_router_object: false,
    };

    /// BCU 1, System 1: masks 0010h to 0013h and their power-line
    /// counterparts 1011h to 1013h. Everything is managed through memory.
    pub(super) const BCU_1: Self = Self { name: "BCU 1", interface_objects: false, ..Self::COMMON };

    /// BCU 2, System 2: masks 0020h, 0021h and 0025h.
    pub(super) const BCU_2: Self = Self { name: "BCU 2", ..Self::COMMON };

    /// BIM M112, System 7: masks 0701h and 0705h, and 2705h and 5705h on RF
    /// and KNX IP.
    pub(super) const SYSTEM_7: Self = Self { name: "System 7", ..Self::COMMON };

    /// The first BIM M112 mask, 0700h. It has no property services yet,
    /// and still numbers its load state machines like the object types
    /// later masks declare: device, address table, association table,
    /// application and PEI program.
    pub(super) const SYSTEM_7_0700: Self =
        Self { name: "BIM M112 7.0", interface_objects: false, implicit_object_types: 5, ..Self::SYSTEM_7 };

    /// System B: masks 07B0h, 17B0h, 27B0h and 57B0h.
    pub(super) const SYSTEM_B: Self = Self { name: "System B", ..Self::COMMON };

    /// System 300: mask 0300h and its variants by management descriptor.
    pub(super) const SYSTEM_300: Self = Self { name: "System 300", ..Self::COMMON };

    /// The couplers before firmware 1.2: masks 0900h, 0910h and 0911h.
    /// They are managed like a BCU 1, through memory.
    pub(super) const COUPLER: Self = Self { name: "Coupler", interface_objects: false, ..Self::COMMON };

    /// Coupler 1.2 and the KNXnet/IP router: masks 0912h and 091Ah. They
    /// have interface objects, and answer a long memory service wrongly
    /// although their connection carries long frames.
    pub(super) const COUPLER_1_2: Self = Self { name: "Coupler 1.2", long_memory_services: false, ..Self::COMMON };

    /// A coupler managed like a BCU 1 whose firmware is 2.0 or later.
    /// Master Data lists none. One is asked what any device with interface
    /// objects is asked, and none of what is known of firmware 1.x is
    /// assumed of it.
    pub(super) const COUPLER_LATER: Self = Self { name: "Coupler", ..Self::COMMON };

    /// The media coupler between twisted pair and power line: mask 1900h.
    pub(super) const MEDIA_COUPLER_PL: Self =
        Self { name: "Media Coupler PL-TP", interface_objects: false, ..Self::COMMON };

    /// The media coupler between twisted pair and RF: mask 2920h. It is
    /// managed like a System B device and has a router object for each
    /// side.
    pub(super) const MEDIA_COUPLER_RF: Self =
        Self { name: "Media Coupler RF-TP", secondary_router_object: true, ..Self::COMMON };

    /// A mask without a management model, which nothing is downloaded to
    /// (the cEMI servers 0310h and 1310h, the placeholder of a device whose
    /// security hides its descriptor). It is asked what a tool may ask any
    /// device.
    pub(super) const UNMANAGED: Self = Self { name: "Unmanaged", ..Self::COMMON };
}

// ================================================================================
// Which family a mask belongs to
// ================================================================================

impl Family {
    /// The family of mask `mask_version`, which Master Data says is managed
    /// by `model`.
    ///
    /// The management model decides, since it says how a device is loaded.
    /// It does not tell a coupler from an end device (couplers share the
    /// model of the devices their firmware descends from), nor one firmware
    /// from the next where a family changed with it; the mask version
    /// tells those apart.
    pub(super) const fn of(model: ManagementModel, mask_version: u16) -> Self {
        let coupler = is_coupler(mask_version);
        let firmware = firmware_version(mask_version);

        match model {
            ManagementModel::None => Self::UNMANAGED,

            ManagementModel::Bcu1 if !coupler => Self::BCU_1,
            ManagementModel::Bcu1 if firmware < 0x12 => Self::COUPLER,
            ManagementModel::Bcu1 if firmware < 0x20 => Self::COUPLER_1_2,
            ManagementModel::Bcu1 => Self::COUPLER_LATER,

            ManagementModel::Bcu2 => Self::BCU_2,

            ManagementModel::BimM112 if coupler => Self::MEDIA_COUPLER_PL,
            ManagementModel::BimM112 if firmware == 0x00 => Self::SYSTEM_7_0700,
            ManagementModel::BimM112 => Self::SYSTEM_7,

            ManagementModel::SystemB if coupler => Self::MEDIA_COUPLER_RF,
            ManagementModel::SystemB => Self::SYSTEM_B,

            ManagementModel::PropertyBased => Self::SYSTEM_300,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ManagementModel::{Bcu1, Bcu2, BimM112, None as NoModel, PropertyBased, SystemB};

    /// Every mask Master Data lists, with its management model there.
    #[test]
    fn every_mask_of_master_data_has_its_family() {
        for (mask_version, model, family) in [
            (0x0001, NoModel, Family::UNMANAGED),
            (0x0010, Bcu1, Family::BCU_1),
            (0x0011, Bcu1, Family::BCU_1),
            (0x0012, Bcu1, Family::BCU_1),
            (0x0013, Bcu1, Family::BCU_1),
            (0x0020, Bcu2, Family::BCU_2),
            (0x0021, Bcu2, Family::BCU_2),
            (0x0025, Bcu2, Family::BCU_2),
            (0x0300, PropertyBased, Family::SYSTEM_300),
            (0x0310, NoModel, Family::UNMANAGED),
            (0x0700, BimM112, Family::SYSTEM_7_0700),
            (0x0701, BimM112, Family::SYSTEM_7),
            (0x0705, BimM112, Family::SYSTEM_7),
            (0x07B0, SystemB, Family::SYSTEM_B),
            (0x0900, Bcu1, Family::COUPLER),
            (0x0910, Bcu1, Family::COUPLER),
            (0x0911, Bcu1, Family::COUPLER),
            (0x0912, Bcu1, Family::COUPLER_1_2),
            (0x091A, Bcu1, Family::COUPLER_1_2),
            (0x1011, Bcu1, Family::BCU_1),
            (0x1012, Bcu1, Family::BCU_1),
            (0x1013, Bcu1, Family::BCU_1),
            (0x1310, NoModel, Family::UNMANAGED),
            (0x17B0, SystemB, Family::SYSTEM_B),
            (0x1900, BimM112, Family::MEDIA_COUPLER_PL),
            (0x2705, BimM112, Family::SYSTEM_7),
            (0x27B0, SystemB, Family::SYSTEM_B),
            (0x2920, SystemB, Family::MEDIA_COUPLER_RF),
            (0x5705, BimM112, Family::SYSTEM_7),
            (0x57B0, SystemB, Family::SYSTEM_B),
            (0x6800, NoModel, Family::UNMANAGED),
            (0x6900, NoModel, Family::UNMANAGED),
            (0xFFFF, NoModel, Family::UNMANAGED),
        ] {
            assert_eq!(Family::of(model, mask_version), family, "mask {mask_version:04X}");
        }
    }

    /// What is known of couplers holds for the firmware it was seen on. A
    /// later one that Master Data files under the same management model
    /// inherits none of it.
    #[test]
    fn a_later_coupler_firmware_inherits_nothing_from_firmware_1() {
        assert_eq!(Family::of(Bcu1, 0x0920), Family::COUPLER_LATER);
        assert_eq!(Family::of(Bcu1, 0x091F), Family::COUPLER_1_2);

        assert!(Family::COUPLER_LATER.interface_objects);
        assert!(Family::COUPLER_LATER.long_memory_services);
    }

    #[test]
    fn a_coupler_is_told_by_its_firmware_type_on_any_medium() {
        for mask_version in [0x0900, 0x0910, 0x0911, 0x0912, 0x091A, 0x1900, 0x2920, 0x6900] {
            assert!(is_coupler(mask_version), "mask {mask_version:04X}");
        }

        for mask_version in [0x0012, 0x0020, 0x0300, 0x0705, 0x07B0, 0x57B0, 0xFFFF] {
            assert!(!is_coupler(mask_version), "mask {mask_version:04X}");
        }
    }

    #[test]
    fn only_power_line_lacks_long_frames() {
        for mask_version in [0x1012, 0x1310, 0x17B0, 0x1900] {
            assert!(!medium_carries_long_frames(mask_version), "mask {mask_version:04X}");
        }

        for mask_version in [0x0012, 0x07B0, 0x27B0, 0x2920, 0x57B0, 0xFFFF] {
            assert!(medium_carries_long_frames(mask_version), "mask {mask_version:04X}");
        }
    }
}
