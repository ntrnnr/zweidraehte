//! What the engine knows about a device family beyond its Master Data.
//!
//! Master Data describes a mask by its resources, features and procedures,
//! and [`DeviceProfile`](super::DeviceProfile) reads those. It leaves out
//! behaviour that every device of a family shares and no element states:
//! whether the family has interface objects at all, how much memory one
//! service may carry, which objects it numbers without declaring them.
//!
//! This module states each such rule once, as a fact of a [`Family`]. It is
//! the only place in the engine that asks a mask version for its parts. The
//! tasks ask the profile for a fact; none asks which family a device
//! belongs to, so none can grow a branch per family.
//!
//! A new rule becomes a field of [`Family`]. Its doc comment says what the
//! engine does with the fact, the families that deviate from
//! [`Family::COMMON`] set it, and the task that needs it reads it through
//! the profile.
//!
//! Each fact says what it rests on: a clause of the KNX specification, or
//! what Master Data names for the family's masks. A fact that rests on
//! neither carries a TODO that says so, and says what was looked for.

use super::schema::{ManagementModel, ResourceFlavour};
use crate::image::Image;
use crate::location::{ImageRange, ResourceLocation};
use zweidraehte_proto::device::MaskVersion;

// ================================================================================
// What the mask version itself says
// ================================================================================

// Master Data names a mask's medium and its management model, so the
// engine reads only three things from the parts of the mask version
// (03/05/01 §4.1.2.1): whether the firmware is a coupler's, how far a
// firmware has come where a family changed with it, and whether an RF
// mask is a system component's.

/// The firmware type of line, backbone and media couplers (03/05/01
/// §4.1.2.2, Table 7).
const COUPLER: u8 = 0x9;
/// The firmware version of the KNXnet/IP router among the couplers: mask
/// 091Ah (03/05/01 §4.1.2.2, Table 7).
const IP_ROUTER_FIRMWARE: u8 = 0x1A;
/// The medium types of TP1, KNX PL110, KNX RF and KNX IP (03/05/01
/// §4.1.2.2, Table 7).
const TP1: u8 = 0x0;
const PL110: u8 = 0x1;
const RF: u8 = 0x2;
const KNX_IP: u8 = 0x5;

/// Whether the mask is a coupler's, on any medium and under any management
/// model. The project model has no separate device class.
pub(super) const fn is_coupler(mask_version: MaskVersion) -> bool {
    mask_version.firmware_type() == COUPLER
}

/// Whether the mask is an RF system component's and no end device's: the
/// media coupler between twisted pair and RF (2920h), or the RF USB
/// interface (2311h, 06/03/31). Either may come with an RF Multi program,
/// and has none of what an RF Multi end device adds to its mask.
// TODO: this takes every RF mask of firmware type 3 for an interface. A
// System 300 on RF (2300h) would be an end device; Master Data lists none.
pub(super) const fn is_rf_system_component(mask_version: MaskVersion) -> bool {
    mask_version.medium_type() == RF && matches!(mask_version.firmware_type(), COUPLER | SYSTEM_300)
}

/// Whether the mask's medium carries frames longer than a standard one.
/// Power line has none.
pub(super) const fn medium_carries_long_frames(mask_version: MaskVersion) -> bool {
    mask_version.medium_type() != PL110
}

/// Whether the mask's medium is KNX IP.
pub(super) const fn is_on_knx_ip(mask_version: MaskVersion) -> bool {
    mask_version.medium_type() == KNX_IP
}

/// Whether the mask is a KNXnet/IP router's: a coupler on a twisted-pair
/// line whose main side is the IP network. Master Data names twisted pair
/// as the only medium of its mask.
pub(super) const fn is_ip_router(mask_version: MaskVersion) -> bool {
    is_coupler(mask_version)
        && mask_version.medium_type() == TP1
        && mask_version.firmware_version() == IP_ROUTER_FIRMWARE
}

/// Whether a device of the mask has a KNXnet/IP side: its medium is KNX
/// IP, or it is a KNXnet/IP router.
pub(super) const fn has_knx_ip_side(mask_version: MaskVersion) -> bool {
    is_on_knx_ip(mask_version) || is_ip_router(mask_version)
}

// ================================================================================
// Which entry of Master Data a mask version means
// ================================================================================

/// The firmware type of System 300 and of the interfaces that descend from
/// it (03/05/01 §4.1.2.2, Table 7).
const SYSTEM_300: u8 = 0x3;
/// The property-based mask without a management descriptor.
const BARE_SYSTEM_300: &str = "MV-0300";
/// The variant a bare property-based mask means.
const STANDARD_SYSTEM_300: &str = "MV-0300-01000001000000000000";

/// Whether devices of the mask version come in variants that only their
/// management descriptor tells apart (the device object's PID 72): System
/// 300, firmware 0.0 of its type. The interfaces of the same firmware type
/// have none.
pub(super) const fn has_variants(mask_version: MaskVersion) -> bool {
    mask_version.firmware_type() == SYSTEM_300 && mask_version.firmware_version() == 0x00
}

/// The identifier Master Data files a mask version under: its four
/// hexadecimal digits and, for a variant, the management descriptor the
/// device reports.
pub(super) fn mask_id(mask_version: MaskVersion, management_descriptor: Option<&[u8]>) -> String {
    let mut id = format!("MV-{:04X}", mask_version.as_u16());

    if let Some(descriptor) = management_descriptor {
        id.push('-');
        id.extend(descriptor.iter().map(|octet| format!("{octet:02X}")));
    }

    id
}

/// The entry of Master Data a product means by `mask_id`. A product that
/// names the bare System 300 mask means its standard variant.
pub(super) fn master_data_id(mask_id: &str) -> &str {
    if mask_id == BARE_SYSTEM_300 { STANDARD_SYSTEM_300 } else { mask_id }
}

/// The mask version an identifier of Master Data names: the four
/// hexadecimal digits it starts with. `None` for any other spelling.
pub(super) fn mask_version_of(mask_id: &str) -> Option<MaskVersion> {
    let digits = mask_id.strip_prefix("MV-")?.get(..4)?;

    u16::from_str_radix(digits, 16).ok().map(MaskVersion::from)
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
    ///
    /// The Profiles volume leaves interface objects to the device for
    /// System 1, BCU 1 and mask 0700h (06 Profiles §4.2) and for the
    /// couplers of masks 0910h and 0911h (§5.3.1). Master Data names no
    /// property for any mask of the families that have none here, and
    /// that is what the engine goes by.
    pub interface_objects: bool,

    /// How many of the lowest object indexes name their own object type on
    /// a mask that declares no interface objects. The load controls of such
    /// a mask address its load state machines by these indexes. A load
    /// state machine is numbered by the type of the object it is in:
    /// address table 1, association table 2, application program 3 and
    /// PEI program 4 (03/05/02 §3.31.1).
    pub implicit_object_types: u8,

    /// Whether one memory service may carry more than 12 octets where the
    /// connection carries long frames. Twelve is what a device without
    /// extended frames takes; one with them takes what the way to it
    /// carries (03/05/02 §3.16.2, §3.18.2).
    pub long_memory_services: bool,

    /// Whether a coupler has a second router object, for its other side:
    /// one for each side, the primary side's at the lower index (06/02/01
    /// §1.1).
    pub secondary_router_object: bool,

    /// The memory the application program writes itself while it runs, by
    /// the checksum limit that leaves it unguarded. A device that has run
    /// holds other octets there than it was loaded with, so a comparison
    /// leaves them out.
    pub checksum_limit: Option<ChecksumLimit>,

    /// Where the image holds the device's individual address, as an
    /// address in standard memory. The address is programmed on its own,
    /// so an application download leaves its two octets as the device has
    /// them.
    pub individual_address: Option<u32>,

    /// Memory whose values a build fixes, whatever a program holds there:
    /// addresses in standard memory with their values, in ascending
    /// order. They are written only where one segment of the image holds
    /// all of them.
    pub fixed_memory: &'static [(u32, u8)],

    /// The interface object a second application program has. A download
    /// of the parameters alone leaves out the controls that address it
    /// while the device has no second program.
    pub second_program_object: Option<u8>,

    /// The object that a legacy comparison of the application identifier
    /// means where it names object 3. Programs made for an earlier system
    /// name the application object by the index it had there.
    pub legacy_application_object: Option<u8>,

    /// The load state machine of a second application program, where each
    /// program's own procedure may only drive its program's machines. The
    /// first program's keeps every other machine, the second's this one
    /// and those behind it. Without a second program the first still
    /// unloads this machine. It is machine 4, the PEI program's (03/05/02
    /// §3.31.1).
    pub second_program_machine: Option<u8>,

    /// The lowest load state machine at which a task segment announces
    /// the first application program. It does so up to machine 3; machine
    /// 4 announces a second program.
    pub lowest_program_machine: u8,

    /// Where the PEI type lies when Master Data names no place for it.
    pub pei_type: Option<ResourceLocation>,

    /// Whether an image is built for simple management where Master Data
    /// leaves the management style to the device and the product loads by
    /// the mask's default procedure.
    pub simple_management_by_default: bool,

    /// The legacy version of the Master Data configuration a device is
    /// loaded by, unless its program asks for the current programming
    /// style.
    pub legacy_configuration: Option<u32>,

    /// Whether the coupler joins two twisted-pair segments, where Master
    /// Data names one medium for its mask. Placed on a device address it
    /// works as a repeater (03/05/01 §4.5.10.2). It is set up so in the
    /// current programming style only.
    pub couples_twisted_pair: bool,

    /// Whether the association table is built into a segment the program
    /// brings for it. A program without such a segment leaves the table no
    /// place, so a download that writes group communication is refused
    /// for it.
    pub association_segment_required: bool,

    /// Where a coupler keeps its settings in memory. A coupler with them
    /// clears its filter table as it restarts, when asked to there.
    pub coupler_memory: Option<CouplerMemory>,

    /// Whether a device takes its individual address by its KNX serial
    /// number.
    pub serial_addressing: SerialAddressing,

    /// The layout of the family's group tables, for a mask whose Master
    /// Data names no flavour of its group object table. `None` for a
    /// family without group communication.
    pub table_format: Option<TableFormat>,
}

/// The layout a device's group address, association and object tables are
/// built and read in.
///
/// Exhaustive by design: these are the layouts the engine writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TableFormat {
    /// Tables in the memory of a BCU 1.
    Bcu1,
    /// The same tables as a BCU 2 keeps them.
    Bcu2,
    /// Tables in the memory of a BIM M112.
    System7,
    /// Tables in the relative memory of a System B device's load state
    /// machines.
    SystemB,
    /// Tables as property arrays.
    System300,
}

impl TableFormat {
    /// The layout that the flavour of a group object table names.
    pub(super) const fn of_object_table(flavour: ResourceFlavour) -> Option<Self> {
        match flavour {
            ResourceFlavour::GroupObjectTableBcu10
            | ResourceFlavour::GroupObjectTableBcu11
            | ResourceFlavour::GroupObjectTableBcu1Pl => Some(Self::Bcu1),
            ResourceFlavour::GroupObjectTableBcu2 => Some(Self::Bcu2),
            ResourceFlavour::GroupObjectTableM112 => Some(Self::System7),
            ResourceFlavour::GroupObjectTableSystemB => Some(Self::SystemB),
            ResourceFlavour::GroupObjectTableSystem300 => Some(Self::System300),
            _ => None,
        }
    }

    /// How many bits the type field of an object's row has, for a layout
    /// whose rows have one. A build refuses an object whose size the field
    /// cannot name.
    ///
    /// The descriptor of a BCU 1 and of a BCU 2 loaded like one keeps
    /// bits 6 and 7 of its type octet reserved (03/05/01 §4.18.3.1.2.1);
    /// System B's descriptor gives the type the whole octet
    /// (§4.18.6.2.4.1.1, Table 87).
    // TODO: no document found has the descriptor of a System 7 device:
    // 03/05/01 names no System 7 mask for either layout, and 06/01/33
    // §4.7.1 leaves the realisation of mask 2705h open. Name the product
    // data that shows its six bits.
    pub(crate) const fn object_type_field_bits(self) -> Option<u32> {
        match self {
            Self::Bcu1 | Self::Bcu2 | Self::System7 => Some(6),
            Self::SystemB => Some(8),
            Self::System300 => None,
        }
    }
}

/// Whether the devices of a profile take their individual address by KNX
/// serial number (`NM_IndividualAddress_SerialNumber_Write`), as the
/// Profiles volume requires it of them.
///
/// Exhaustive by design: a profile requires the feature, leaves it to the
/// device, or does not have it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerialAddressing {
    /// Every device of the profile does.
    Required,
    /// The profile leaves it to the device, or says nothing of it.
    Optional,
    /// No device of the profile does.
    Unsupported,
}

/// The cells of a coupler's memory that hold its settings. The
/// specification names the four in standard memory `LKstat`, `LKerror`,
/// `LKdef` and `LKgrpconf` (03/05/01 §5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CouplerMemory {
    /// The coupler's mode, in standard memory. Bit 0 says that its filter
    /// table is valid.
    pub mode: u32,
    /// Its error flags, in standard memory. A flag is raised where its bit
    /// is 0.
    pub error: u32,
    /// How it routes frames by their destination address, in standard
    /// memory.
    pub configuration: u32,
    /// How it routes group telegrams, in standard memory.
    pub group_configuration: u32,
    /// The cell of its filter memory that asks for a cleared filter table
    /// and reports one.
    pub filter_table_state: u32,
}

/// A page of EEPROM that the device guards by a checksum, up to a limit
/// its application program sets (09/04/01 §3.1.10.3.7, `CheckLim`).
///
/// What lies from the limit on is left out of the checksum, because the
/// application writes there itself: values it keeps over a power failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ChecksumLimit {
    /// The first address of the guarded page.
    pub page: u32,
    /// The address of the octet that holds the limit, as an offset into
    /// the page.
    pub limit_at: u32,
    /// The first address behind the unguarded memory: the octet that
    /// holds the checksum.
    pub end: u32,
}

impl ChecksumLimit {
    /// The unguarded memory, by the limit `image` holds. `None` where the
    /// image does not hold the limit, or the limit leaves nothing out.
    pub(super) fn unguarded(&self, image: &Image) -> Option<ImageRange> {
        let segment = image.covering(ResourceLocation::standard_memory(self.limit_at), 1)?;
        let limit = segment.data()[(self.limit_at - segment.location().start()) as usize];

        let start = self.page + u32::from(limit);
        (start < self.end).then(|| ImageRange::new(ResourceLocation::standard_memory(start), self.end - start))
    }
}

// ================================================================================
// The families
// ================================================================================

// Whether a family takes its address by serial number is the Profiles
// volume's to say: 06 Profiles §4.4 for end devices (not System 1 and
// BCU 1; mandatory from System 2 on), §5.5 for couplers (optional for
// masks 0910h to 0912h, mandatory for the KNXnet/IP router) and 06/02/42
// §2.4.4 for mask 2920h (mandatory). Mask 1900h is a coupler of the same
// class as 0910h to 0912h (§1.2) and has no entry of its own.

impl Family {
    /// What holds unless a family says otherwise: a device that is managed
    /// through interface objects and takes long memory services. Whether
    /// it takes its address by serial number is left to the device.
    const COMMON: Self = Self {
        name: "",
        interface_objects: true,
        implicit_object_types: 0,
        long_memory_services: true,
        secondary_router_object: false,
        checksum_limit: None,
        individual_address: None,
        fixed_memory: &[],
        second_program_object: None,
        legacy_application_object: None,
        second_program_machine: None,
        lowest_program_machine: 1,
        pei_type: None,
        simple_management_by_default: false,
        legacy_configuration: None,
        couples_twisted_pair: false,
        association_segment_required: false,
        coupler_memory: None,
        serial_addressing: SerialAddressing::Optional,
        table_format: None,
    };

    /// BCU 1, System 1: masks 0010h to 0013h and their power-line
    /// counterparts 1011h to 1013h. Everything is managed through memory:
    /// Master Data names no property for any of these masks.
    ///
    /// Its EEPROM is guarded by a checksum from 0108h up to the limit that
    /// the octet at 0108h names (09/04/01 §3.1.10.3.7, and §4.1.10.3.8 on
    /// power line). The user EEPROM ends at 01FEh and the octet at 01FFh
    /// is the checksum itself (§3.1.10.3.1, §3.1.10.3.22), so the
    /// unguarded memory ends before it and 01FFh stays in a comparison.
    ///
    /// The individual address follows the length of the address table at
    /// 0116h (03/05/01 §4.16.3.1, §4.16.3.2).
    // TODO: Master Data names 0117h as the `IndividualAddress` resource of
    // BCU 1 and BCU 2 masks; read it from there. Mask 091Ah names it too
    // and is not treated so.
    pub(super) const BCU_1: Self = Self {
        name: "BCU 1",
        interface_objects: false,
        checksum_limit: Some(ChecksumLimit { page: 0x100, limit_at: 0x108, end: 0x1FF }),
        individual_address: Some(0x117),
        serial_addressing: SerialAddressing::Unsupported,
        table_format: Some(TableFormat::Bcu1),
        ..Self::COMMON
    };

    /// BCU 2, System 2: masks 0020h, 0021h and 0025h. It keeps the address
    /// table where a BCU 1 has it (03/05/01 §4.16.4.2).
    ///
    /// A BCU 2 can be managed like a BCU 1 or by load state machines
    /// (09/04/01 §5.1.2.2), and is loaded the first way by its mask's
    /// default procedure: Master Data names both ways as the `simple` and
    /// the `lsm` management style of its resources, and the procedure
    /// writes memory. A task segment may announce its program at machine 0
    /// as well.
    // TODO: no document found has a program at machine 0. The machines
    // are numbered from the address table at 1 (03/05/02 §3.31.1), and
    // Master Data names machines 1 to 3 for these masks. Name the product
    // that announces itself there.
    pub(super) const BCU_2: Self = Self {
        name: "BCU 2",
        individual_address: Some(0x117),
        lowest_program_machine: 0,
        simple_management_by_default: true,
        serial_addressing: SerialAddressing::Required,
        table_format: Some(TableFormat::Bcu2),
        ..Self::COMMON
    };

    /// Where a BIM M112 keeps its PEI type: property 16 of the application
    /// program object (`PID_PEI_TYPE`, 03/05/01 §4.2.16; 06 Profiles A.2.6
    /// lists it for that object of System 7). Master Data names no
    /// `PeiType` resource for these masks.
    const BIM_M112_PEI_TYPE: ResourceLocation = ResourceLocation::system_property(3, 16, 0);

    /// BIM M112, System 7: masks 0701h and 0705h, and 2705h and 5705h on RF
    /// and KNX IP. Its address table starts at 4000h, the individual
    /// address behind its length (03/05/01 §4.16.9, which names mask 5705h;
    /// Master Data places the table of every System 7 mask there).
    ///
    /// Its application program has load state machines 1 to 3, a second
    /// one machine 4 (03/05/02 §3.31.1).
    ///
    /// Its association table lies where the program says, in a segment the
    /// program brings (03/05/03 §3.9.2.2 for mask 5705h; Master Data
    /// reaches the table of every System 7 mask through a pointer).
    pub(super) const SYSTEM_7: Self = Self {
        name: "System 7",
        individual_address: Some(0x4001),
        second_program_machine: Some(4),
        pei_type: Some(Self::BIM_M112_PEI_TYPE),
        association_segment_required: true,
        serial_addressing: SerialAddressing::Required,
        table_format: Some(TableFormat::System7),
        ..Self::COMMON
    };

    /// The first BIM M112 mask, 0700h. It has no property services yet,
    /// and still numbers its load state machines like the object types
    /// later masks declare: device, address table, association table,
    /// application and PEI program. Master Data names no property for the
    /// mask, and its procedures address machines 1 to 4.
    pub(super) const SYSTEM_7_0700: Self =
        Self { name: "BIM M112 7.0", interface_objects: false, implicit_object_types: 5, ..Self::SYSTEM_7 };

    /// System B: masks 07B0h, 17B0h, 27B0h and 57B0h. Its application
    /// program is object 4 and a second one object 5, where a System 7
    /// device has them at 3 and 4: the indexes of its objects are fixed,
    /// and the group object table is object 3 (03/05/03 §3.9.3.3).
    // TODO: Master Data names both objects as the locations of the
    // `ApplicationId` and `PeiprogId` resources; read them from there.
    pub(super) const SYSTEM_B: Self = Self {
        name: "System B",
        second_program_object: Some(5),
        legacy_application_object: Some(4),
        serial_addressing: SerialAddressing::Required,
        table_format: Some(TableFormat::SystemB),
        ..Self::COMMON
    };

    /// System 300: mask 0300h and its variants by management descriptor
    /// (03/05/01 §4.3.23). Its group tables are properties (§4.16.7,
    /// §4.17.5, §4.18.5), at the places Master Data names.
    pub(super) const SYSTEM_300: Self = Self {
        name: "System 300",
        serial_addressing: SerialAddressing::Required,
        table_format: Some(TableFormat::System300),
        ..Self::COMMON
    };

    /// Where a coupler before firmware 2.0 keeps its settings: 0119h to
    /// 011Ch in standard memory (03/05/01 §5.1, for masks 0910h and
    /// 0911h).
    // TODO: Master Data names the four cells of standard memory as the
    // resources `LcMode`, `LcError`, `LcConfig` and `LcGrpConfig` for
    // masks 0900h to 0911h and the legacy configuration of 0912h, though
    // not for the KNXnet/IP router's. Read them from there where named.
    // TODO: no document found has the cell of filter memory at 0424h, nor
    // bit 0 of the mode as the mark of a valid filter table: §5.1 gives
    // the low bits of `LKstat` to the kind of coupler. Name the device
    // that shows both.
    const COUPLER_MEMORY: CouplerMemory = CouplerMemory {
        mode: 0x119,
        error: 0x11A,
        configuration: 0x11B,
        group_configuration: 0x11C,
        filter_table_state: 0x424,
    };

    /// The registers a coupler before firmware 2.0 keeps in its EEPROM,
    /// with the values a build gives them: the run error flags at 010Dh,
    /// none raised (09/04/01 §3.1.10.3.12), an address table that holds
    /// the individual address alone at 0116h (03/05/01 §5.1: the length
    /// "shall be 1"), and the coupler's error flags, none raised, and its
    /// configuration from 011Ah on (§5.1).
    // TODO: no document found has C3h at 0112h to 0115h, which §5.1 calls
    // unused in mask 0910h and the repetition counters of mask 0911h, nor
    // CCh and FFh as the configuration at 011Bh and 011Ch. Name the device
    // or the product data that shows them.
    const COUPLER_REGISTERS: &'static [(u32, u8)] = &[
        (0x10D, 0xFF),
        (0x112, 0xC3),
        (0x113, 0xC3),
        (0x114, 0xC3),
        (0x115, 0xC3),
        (0x116, 0x01),
        (0x11A, 0xFF),
        (0x11B, 0xCC),
        (0x11C, 0xFF),
    ];

    /// The couplers before firmware 1.2: masks 0900h, 0910h and 0911h.
    /// They are managed like a BCU 1, through memory: Master Data names no
    /// property for them. They pass no extended frames (03/05/03
    /// §2.6.2.3).
    pub(super) const COUPLER: Self = Self {
        name: "Coupler",
        interface_objects: false,
        fixed_memory: Self::COUPLER_REGISTERS,
        coupler_memory: Some(Self::COUPLER_MEMORY),
        ..Self::COMMON
    };

    /// Coupler 1.2: mask 0912h. It has interface objects (06 Profiles
    /// §5.3.1), and answers a long memory service wrongly although its
    /// connection carries long frames.
    ///
    /// Master Data describes it twice: as it was first programmed, under
    /// legacy version 1, and as programs made for the current style
    /// program it. It is a line coupler between two twisted-pair
    /// segments, though its mask names the medium once (03/05/01 §4.1.2.2,
    /// Table 7).
    // TODO: no document found says how a Coupler 1.2 answers a long
    // memory service. Name the device that answers one wrongly.
    pub(super) const COUPLER_1_2: Self = Self {
        name: "Coupler 1.2",
        long_memory_services: false,
        fixed_memory: Self::COUPLER_REGISTERS,
        legacy_configuration: Some(1),
        couples_twisted_pair: true,
        coupler_memory: Some(Self::COUPLER_MEMORY),
        ..Self::COMMON
    };

    /// The KNXnet/IP router: mask 091Ah. It is a Coupler 1.2 whose main
    /// side is KNX IP (03/05/01 §4.1.2.2, Table 7). Unlike the couplers of
    /// masks 0910h to 0912h it has to take its address by serial number
    /// (06 Profiles §5.5).
    pub(super) const IP_ROUTER: Self = Self {
        name: "KNXnet/IP Router",
        couples_twisted_pair: false,
        serial_addressing: SerialAddressing::Required,
        ..Self::COUPLER_1_2
    };

    /// A coupler managed like a BCU 1 whose firmware is 2.0 or later.
    /// Master Data lists none. One is asked what any device with interface
    /// objects is asked, and none of what is known of firmware 1.x is
    /// assumed of it.
    pub(super) const COUPLER_LATER: Self = Self { name: "Coupler", ..Self::COMMON };

    /// The media coupler between twisted pair and power line: mask 1900h
    /// (03/05/01 §4.1.2.2, Table 7). It is managed like a BIM M112 and its
    /// programs are laid out like one's: Master Data files it under that
    /// management model, and names no property for it.
    // TODO: a coupler has a filter table and no association table, so a
    // build never looks for the segment. Requiring one refuses every full
    // download of such a program; drop it once a product shows that.
    pub(super) const MEDIA_COUPLER_PL: Self = Self {
        name: "Media Coupler PL-TP",
        interface_objects: false,
        second_program_machine: Some(4),
        pei_type: Some(Self::BIM_M112_PEI_TYPE),
        association_segment_required: true,
        ..Self::COMMON
    };

    /// The media coupler between twisted pair and RF: mask 2920h. It is
    /// managed like a System B device and has a router object for each
    /// side (06/02/01 §1.1, 06/02/42 §2.5.1). What the engine knows of a
    /// System B device's program objects is not assumed of it.
    pub(super) const MEDIA_COUPLER_RF: Self = Self {
        name: "Media Coupler RF-TP",
        secondary_router_object: true,
        serial_addressing: SerialAddressing::Required,
        ..Self::COMMON
    };

    /// A mask without a management model, which nothing is downloaded to
    /// (the cEMI servers 0310h and 1310h, the placeholder of a device whose
    /// security hides its descriptor). It is asked what a tool may ask any
    /// device, and is not addressed by serial number.
    pub(super) const UNMANAGED: Self =
        Self { name: "Unmanaged", serial_addressing: SerialAddressing::Unsupported, ..Self::COMMON };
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
    pub(super) const fn of(model: ManagementModel, mask_version: MaskVersion) -> Self {
        let coupler = is_coupler(mask_version);
        let firmware = mask_version.firmware_version();

        match model {
            ManagementModel::None => Self::UNMANAGED,

            ManagementModel::Bcu1 if !coupler => Self::BCU_1,
            ManagementModel::Bcu1 if firmware < 0x12 => Self::COUPLER,
            ManagementModel::Bcu1 if firmware == IP_ROUTER_FIRMWARE => Self::IP_ROUTER,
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
            (0x091A, Bcu1, Family::IP_ROUTER),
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
            assert_eq!(Family::of(model, MaskVersion::from(mask_version)), family, "mask {mask_version:04X}");
        }
    }

    #[test]
    fn the_memory_behind_a_checksum_limit_is_what_the_image_says() {
        use crate::Segment;

        let limit = Family::BCU_1.checksum_limit.expect("a BCU 1 guards its EEPROM by a checksum");
        let page = |limit: u8| {
            let mut octets = vec![0u8; 0x100];
            octets[8] = limit;

            let mut image = Image::new();
            image.merge(Segment::unmasked(ResourceLocation::standard_memory(0x100), octets));

            image
        };
        let from = |start, size| Some(ImageRange::new(ResourceLocation::standard_memory(start), size));

        // From the limit to the octet before the last of the page.
        assert_eq!(limit.unguarded(&page(0xE0)), from(0x1E0, 0x1F));
        assert_eq!(limit.unguarded(&page(0xFE)), from(0x1FE, 1));

        // A limit at the end of the page leaves nothing out, and only an
        // image that holds the octet tells the limit.
        assert_eq!(limit.unguarded(&page(0xFF)), None);
        assert_eq!(limit.unguarded(&Image::new()), None);
    }

    #[test]
    fn only_a_bcu_1_has_a_checksum_limit() {
        for family in [
            Family::BCU_2,
            Family::SYSTEM_7,
            Family::SYSTEM_7_0700,
            Family::SYSTEM_B,
            Family::SYSTEM_300,
            Family::COUPLER,
            Family::COUPLER_1_2,
            Family::IP_ROUTER,
            Family::COUPLER_LATER,
            Family::MEDIA_COUPLER_PL,
            Family::MEDIA_COUPLER_RF,
            Family::UNMANAGED,
        ] {
            assert_eq!(family.checksum_limit, None, "{}", family.name);
        }
    }

    /// What is known of couplers holds for the firmware it was seen on. A
    /// later one that Master Data files under the same management model
    /// inherits none of it.
    #[test]
    fn a_later_coupler_firmware_inherits_nothing_from_firmware_1() {
        let later = Family::of(Bcu1, MaskVersion::from(0x0920));

        assert_eq!(later, Family::COUPLER_LATER);
        assert_eq!(Family::of(Bcu1, MaskVersion::from(0x091F)), Family::COUPLER_1_2);

        assert!(later.interface_objects);
        assert!(later.long_memory_services);
        assert!(later.fixed_memory.is_empty());
    }

    #[test]
    fn a_coupler_is_told_by_its_firmware_type_on_any_medium() {
        for mask_version in [0x0900, 0x0910, 0x0911, 0x0912, 0x091A, 0x1900, 0x2920, 0x6900] {
            assert!(is_coupler(MaskVersion::from(mask_version)), "mask {mask_version:04X}");
        }

        for mask_version in [0x0012, 0x0020, 0x0300, 0x0705, 0x07B0, 0x57B0, 0xFFFF] {
            assert!(!is_coupler(MaskVersion::from(mask_version)), "mask {mask_version:04X}");
        }
    }

    /// The rule this replaced read the first two digits of the mask's
    /// identifier: 29 and 23. Every mask Master Data lists gets the answer
    /// it had, and so do the masks of either kind it does not list.
    #[test]
    fn an_rf_system_component_is_a_coupler_or_an_interface_on_rf() {
        for mask_version in [0x2920, 0x2311, 0x2900, 0x2300] {
            assert!(is_rf_system_component(MaskVersion::from(mask_version)), "mask {mask_version:04X}");
        }

        // End devices on RF, and couplers and interfaces on another medium.
        for mask_version in [
            0x2705, 0x27B0, 0x0001, 0x0012, 0x0020, 0x0300, 0x0310, 0x0705, 0x07B0, 0x0900, 0x0912, 0x091A, 0x1012,
            0x1310, 0x17B0, 0x1900, 0x5705, 0x57B0, 0x6800, 0x6900, 0xFFFF,
        ] {
            assert!(!is_rf_system_component(MaskVersion::from(mask_version)), "mask {mask_version:04X}");
        }
    }

    #[test]
    fn only_system_300_needs_its_management_descriptor_to_be_told_apart() {
        // On any medium.
        for mask_version in [0x0300, 0x1300, 0x2300] {
            assert!(has_variants(MaskVersion::from(mask_version)), "mask {mask_version:04X}");
        }

        // Not the interfaces of its firmware type, nor a later firmware.
        for mask_version in [0x0310, 0x0311, 0x1310, 0x2311, 0x0301, 0x0012, 0x07B0, 0xFFFF] {
            assert!(!has_variants(MaskVersion::from(mask_version)), "mask {mask_version:04X}");
        }
    }

    #[test]
    fn a_mask_is_filed_under_its_digits_and_a_variant_under_its_descriptor_too() {
        assert_eq!(mask_id(MaskVersion::from(0x07B0), None), "MV-07B0");
        assert_eq!(mask_id(MaskVersion::from(0x0012), None), "MV-0012");
        assert_eq!(
            mask_id(MaskVersion::from(0x0300), Some(&[0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])),
            "MV-0300-01000001000000000000"
        );

        // A product that names the bare mask means the standard variant.
        assert_eq!(master_data_id("MV-0300"), "MV-0300-01000001000000000000");
        assert_eq!(master_data_id("MV-0300-01000000000000000000"), "MV-0300-01000000000000000000");
        assert_eq!(master_data_id("MV-07B0"), "MV-07B0");
    }

    #[test]
    fn a_knxnet_ip_side_is_told_by_the_medium_or_the_router_mask() {
        for (mask_id, on_ip, router) in [
            ("MV-57B0", true, false),
            ("MV-5705", true, false),
            ("MV-091A", false, true),
            ("MV-0912", false, false),
            ("MV-07B0", false, false),
            ("MV-2920", false, false),
            ("MV-0300-01000001000000000000", false, false),
        ] {
            let mask_version = mask_version_of(mask_id).expect("a mask identifier starts with its digits");

            assert_eq!(is_on_knx_ip(mask_version), on_ip, "{mask_id} medium");
            assert_eq!(is_ip_router(mask_version), router, "{mask_id} router");
            assert_eq!(has_knx_ip_side(mask_version), on_ip || router, "{mask_id} side");
        }

        assert_eq!(mask_version_of("0705"), None);
        assert_eq!(mask_version_of("MV-07"), None);
    }

    #[test]
    fn a_family_takes_its_address_by_serial_number_as_its_profile_requires() {
        use SerialAddressing::{Optional, Required, Unsupported};

        for (family, expected) in [
            (Family::BCU_1, Unsupported),
            (Family::BCU_2, Required),
            (Family::SYSTEM_7, Required),
            (Family::SYSTEM_7_0700, Required),
            (Family::SYSTEM_B, Required),
            (Family::SYSTEM_300, Required),
            (Family::COUPLER, Optional),
            (Family::COUPLER_1_2, Optional),
            (Family::IP_ROUTER, Required),
            (Family::COUPLER_LATER, Optional),
            (Family::MEDIA_COUPLER_PL, Optional),
            (Family::MEDIA_COUPLER_RF, Required),
            (Family::UNMANAGED, Unsupported),
        ] {
            assert_eq!(family.serial_addressing, expected, "{}", family.name);
        }
    }

    #[test]
    fn a_family_names_the_layout_of_its_group_tables() {
        for (family, expected) in [
            (Family::BCU_1, Some(TableFormat::Bcu1)),
            (Family::BCU_2, Some(TableFormat::Bcu2)),
            (Family::SYSTEM_7, Some(TableFormat::System7)),
            (Family::SYSTEM_7_0700, Some(TableFormat::System7)),
            (Family::SYSTEM_B, Some(TableFormat::SystemB)),
            (Family::SYSTEM_300, Some(TableFormat::System300)),
            // A coupler has a filter table, and an unmanaged mask nothing.
            (Family::COUPLER, None),
            (Family::COUPLER_1_2, None),
            (Family::IP_ROUTER, None),
            (Family::COUPLER_LATER, None),
            (Family::MEDIA_COUPLER_PL, None),
            (Family::MEDIA_COUPLER_RF, None),
            (Family::UNMANAGED, None),
        ] {
            assert_eq!(family.table_format, expected, "{}", family.name);
        }

        // Only the layouts with a type field say how wide it is.
        assert_eq!(TableFormat::Bcu1.object_type_field_bits(), Some(6));
        assert_eq!(TableFormat::System7.object_type_field_bits(), Some(6));
        assert_eq!(TableFormat::SystemB.object_type_field_bits(), Some(8));
        assert_eq!(TableFormat::System300.object_type_field_bits(), None);
    }

    #[test]
    fn only_power_line_lacks_long_frames() {
        for mask_version in [0x1012, 0x1310, 0x17B0, 0x1900] {
            assert!(!medium_carries_long_frames(MaskVersion::from(mask_version)), "mask {mask_version:04X}");
        }

        for mask_version in [0x0012, 0x07B0, 0x27B0, 0x2920, 0x57B0, 0xFFFF] {
            assert!(medium_carries_long_frames(MaskVersion::from(mask_version)), "mask {mask_version:04X}");
        }
    }
}
