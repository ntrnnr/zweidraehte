//! Standard interface-object Property IDs (03/05/01 Resources,
//! 03/07/03 Standardized Identifier Tables).
//!
//! Pure wire constants: the same PIDs a device serves and a management
//! client reads or writes, so they live here rather than in either
//! side's crate. General PIDs (1–50) apply to every interface object;
//! the nested modules carry the object-type-specific ranges.
//!
//! Moved verbatim from the device crate's `objects::interface::pid`,
//! which now re-exports this module — device-side paths are unchanged.

use crate::dpt::InterfaceObjectType;

// Property ID constants as defined in KNX specification
//==========================================================================
// Common Properties (available in all/most interface objects)
//==========================================================================

/// Object Type (PID 1) - Identifies the interface object type
/// PDT: PDT_UNSIGNED_INT
pub const OBJECT_TYPE: u16 = 1;

/// Object Name (PID 2) - Optional name string
/// PDT: PDT_UNSIGNED_CHAR[]
pub const OBJECT_NAME: u16 = 2;

/// Semaphor (PID 3)
/// PDT: -
pub const SEMAPHOR: u16 = 3;

/// Group Object Reference (PID 4)
/// PDT: -
pub const GROUP_OBJECT_REFERENCE: u16 = 4;

/// Load State Control (PID 5) - Controls loading of loadable objects
/// PDT: PDT_CONTROL
pub const LOAD_STATE_CONTROL: u16 = 5;

/// Run State Control (PID 6) - Controls execution state
/// PDT: PDT_CONTROL
pub const RUN_STATE_CONTROL: u16 = 6;

/// Table Reference (PID 7) - Pointer to table data
/// PDT: PDT_UNSIGNED_LONG
pub const TABLE_REFERENCE: u16 = 7;

/// Service Control (PID 8) - Service enable flags
/// PDT: PDT_UNSIGNED_INT
pub const SERVICE_CONTROL: u16 = 8;

/// Firmware Revision (PID 9) - Firmware version
/// PDT: PDT_UNSIGNED_CHAR
pub const FIRMWARE_REVISION: u16 = 9;

/// Services Supported (PID 10) - Bitmask of supported services
/// PDT: -
pub const SERVICES_SUPPORTED: u16 = 10;

/// Serial Number (PID 11) - Device serial number
/// PDT: PDT_GENERIC_06
pub const SERIAL_NUMBER: u16 = 11;

/// Manufacturer ID (PID 12) - KNX manufacturer code
/// PDT: PDT_UNSIGNED_INT
pub const MANUFACTURER_ID: u16 = 12;

/// Program Version (PID 13) - Application program version
/// PDT: PDT_GENERIC_05
pub const PROGRAM_VERSION: u16 = 13;

/// Device Control (PID 14) - Device control flags
/// PDT: PDT_GENERIC_01 / PDT_BISET8
/// DPT: DPT_Device_Control (DPT_ID = 21.002)
pub const DEVICE_CONTROL: u16 = 14;

/// Order Info (PID 15) - Order/catalog number
/// PDT: PDT_GENERIC_10
pub const ORDER_INFO: u16 = 15;

/// PEI Type (PID 16) - Physical External Interface type
/// PDT: PDT_UNSIGNED_CHAR
pub const PEI_TYPE: u16 = 16;

/// Port Configuration (PID 17) - Port/interface configuration
/// PDT: PDT_UNSIGNED_CHAR
pub const PORT_CONFIGURATION: u16 = 17;

/// Polling Group Settings (PID 18)
/// PDT: PDT_POLL_GROUP_SETTINGS
pub const POLL_GROUP_SETTINGS: u16 = 18;

/// Manufacturer Data (PID 19)
/// PDT: -
pub const MANUFACTURER_DATA: u16 = 19;

/// Enable (PID 20)
/// PDT: -
pub const ENABLE: u16 = 20;

/// Description (PID 21)
/// PDT: PDT_UNSIGNED_CHAR[] / PDT_REFERENCE
/// DPT: Every character: DPT_UTF_8 (DPT_ID: 28.001)
pub const DESCRIPTION: u16 = 21;

/// File (PID 22)
/// PDT: -
pub const FILE: u16 = 22;

/// Table (PID 23) - Direct access to table data as array property
/// PDT: Variable (depends on table type)
/// For Address Table: 2 bytes per entry (Group Address)
/// For Association Table: 4 bytes per entry (TSAP + ASAP)
/// For Group Object Table: 2 bytes per entry (Type + Flags)
pub const TABLE: u16 = 23;

/// Interface Object Link (PID 24)
/// PDT: PDT_FUNCTION
pub const ENROL: u16 = 24;

/// Version (PID 25)
/// PDT: PDT_VERSION / PDT_GENERIC_02
/// DPT: DPT_Version (DPT_ID = 217.001)
pub const VERSION: u16 = 25;

/// Group Address Assignment (PID 26)
/// PDT: PDT_FUNCTION
pub const GROUP_OBJECT_LINK: u16 = 26;

/// Memory Control Block Table (PID 27)
/// PDT: PDT_GENERIC_08
pub const MCB_TABLE: u16 = 27;

/// Error Code (PID 28)
/// PDT: PDT_UNSIGNED_CHAR
/// DPT: DPT_ErrorClass_System (DPT_ID = 22.001)
pub const ERROR_CODE: u16 = 28;

/// Object Index (AN124) (PID 29)
/// PDT: ?
pub const OBJECT_INDEX: u16 = 29;

/// Download Counter (AN137) (PID 30)
/// PDT: ?
pub const DOWNLOAD_COUNTER: u16 = 30;

/// Device Object PIDs (Object Type 0).
pub mod device {
    /// Routing Count (PID 51)
    pub const ROUTING_COUNT: u16 = 51;

    /// Max Retry Count (PID 52)
    pub const MAX_RETRY_COUNT: u16 = 52;

    /// Error Flags (PID 53)
    pub const ERROR_FLAGS: u16 = 53;

    /// Program Mode (PID 54)
    pub const PROGMODE: u16 = 54;

    /// Product ID (PID 55)
    pub const PRODUCT_ID: u16 = 55;

    /// Max Supported APDU Length (PID 56)
    pub const MAX_APDU_LENGTH: u16 = 56;

    /// Subnet Address (PID 57)
    pub const SUBNET_ADDRESS: u16 = 57;

    /// Device Address (PID 58) - Individual address component
    pub const DEVICE_ADDRESS: u16 = 58;

    /// Config Link (PID 59)
    /// Also known as PB_CONFIG
    pub const CONFIG_LINK: u16 = 59;

    /// Address Report (PID 60)
    pub const ADDR_REPORT: u16 = 60;

    /// Address Check (PID 61)
    pub const ADDR_CHECK: u16 = 61;

    /// Object Value (PID 62)
    pub const OBJECT_VALUE: u16 = 62;

    /// Object Link (PID 63)
    pub const OBJECT_LINK: u16 = 63;

    /// Application (PID 64)
    pub const APPLICATION: u16 = 64;

    /// Parameter (PID 65)
    pub const PARAMETER: u16 = 65;

    /// Object Address (PID 66)
    pub const OBJECT_ADDRESS: u16 = 66;

    /// PSU Type (PID 67)
    pub const PSU_TYPE: u16 = 67;

    /// PSU Status (PID 68)
    pub const PSU_STATUS: u16 = 68;

    /// PSU Enable (PID 69)
    pub const PSU_ENABLE: u16 = 69;

    /// Domain Address (PID 70)
    pub const DOMAIN_ADDRESS: u16 = 70;

    /// Interface Object List (PID 71)
    pub const IO_LIST: u16 = 71;

    /// Management Descriptor (PID 72)
    pub const MGT_DESCRIPTOR: u16 = 72;

    /// PL110 Parameter (PID 73)
    pub const PL110_PARAM: u16 = 73;

    /// RF Repetition Counter (PID 74)
    pub const RF_REPEAT_COUNTER: u16 = 74;

    /// Receive Block Table (PID 75)
    pub const RECEIVE_BLOCK_TABLE: u16 = 75;

    /// Random Pause Table (PID 76)
    pub const RANDOM_PAUSE_TABLE: u16 = 76;

    /// Receive Block Number (PID 77)
    pub const RECEIVE_BLOCK_NR: u16 = 77;

    /// Hardware Type (PID 78)
    pub const HARDWARE_TYPE: u16 = 78;

    /// Retransmitter Number (PID 79)
    pub const RETRANSMITTER_NUMBER: u16 = 79;

    /// Serial Number Table (PID 80)
    pub const SERIAL_NR_TABLE: u16 = 80;

    /// BiBat Master Address (PID 81)
    pub const BIBAT_MASTER_ADDRESS: u16 = 81;

    /// RF Domain Address (Legacy) (PID 82)
    pub const RF_DOMAIN_ADDRESS_LEGACY: u16 = 82;

    /// Device Descriptor (PID 83)
    pub const DEVICE_DESCRIPTOR: u16 = 83;

    /// Metering Filter Table (PID 84)
    pub const METERING_FILTER_TABLE: u16 = 84;

    /// Group Telegram Rate Limitation: Time Base (PID 85)
    pub const GROUP_TELEGR_RATE_LIMIT_TIME_BASE: u16 = 85;

    /// Group Telegram Rate Limitation: Number of Telegrams (PID 86)
    pub const GROUP_TELEGR_RATE_LIMIT_NO_OF_TELEGR: u16 = 86;

    /// Features Supported (PID 89)
    pub const FEATURES_SUPPORTED: u16 = 89;

    /// Easy Configuration: Parameter of Channel 1 (PID 101)
    pub const CHANNEL_01_PARAM: u16 = 101;

    /// Easy Configuration: Parameter of Channel 32 (PID 132)
    pub const CHANNEL_32_PARAM: u16 = 132;

    // /// Compile Time Stack (PID 240)
    // pub const COMPILE_TIME_STACK: u16 = 240;

    // /// Compile Time App (PID 241)
    // pub const COMPILE_TIME_APP: u16 = 241;

    // /// Bootloader Function (PID 242)
    // pub const BOOTLOADER_FUNC: u16 = 242;
}

/// Address Table Object PIDs (Object Type 1).
pub mod address_table {
    /// Extended Frame Format (PID 51)
    pub const EXT_FRAMEFORMAT: u16 = 51;

    /// Max Address Table 1 (PID 52)
    pub const MAX_ADDRTAB1: u16 = 52;

    /// Group Responser Table (PID 53) - PL specific
    pub const GROUP_RESPONSER_TABLE: u16 = 53;
}

/// Application Program Object PIDs (Object Type 3).
pub mod application {
    /// Parameter Reference (PID 51)
    pub const PARAM_REFERENCE: u16 = 51;

    /// Operation Mode (PID 52) - Normal / Diagnostic
    pub const OPERATION_MODE: u16 = 52;
}

/// Group Object Table PIDs (Object Type 9).
pub mod group_object {
    /// GO Diagnostics (PID 66) - Diagnostic control of group objects
    pub const GO_DIAGNOSTICS: u16 = 66;
}

/// Router Object PIDs (Object Type 6).
pub mod router {
    /// Line Status / Medium Status (PID 51) - State of bus line
    pub const LINE_STATUS: u16 = 51;

    /// Main Line Coupler Configuration (PID 52)
    pub const MAIN_LCCONFIG: u16 = 52;

    /// RF Multi Unicast Control (PID 79). `PDT_FUNCTION` of an RF Multi
    /// media coupler (AN186 2.3.3.3.2): in which kind of RF frames it
    /// sends on a frame to one device and listens for one from it.
    pub const RF_MULTI_UNICAST_CONTROL: u16 = 79;

    /// RF Multi Broadcast Control (PID 114). The same for broadcasts
    /// (AN186 2.3.3.4).
    pub const RF_MULTI_BROADCAST_CONTROL: u16 = 114;

    /// Sub Line Coupler Configuration (PID 53)
    pub const SUB_LCCONFIG: u16 = 53;

    /// Main Line Coupler Group Configuration (PID 54)
    pub const MAIN_LCGRPCONFIG: u16 = 54;

    /// Sub Line Coupler Group Configuration (PID 55)
    pub const SUB_LCGRPCONFIG: u16 = 55;

    /// Route Table Control (PID 56)
    pub const ROUTE_TABLE_CONTROL: u16 = 56;

    /// Coupler Services Control (PID 57)
    pub const COUPLER_SERVICES_CONTROL: u16 = 57;

    /// Max APDU Length Router (PID 58) - Max APDU length for routing
    pub const MAX_APDU_LENGTH_ROUTER: u16 = 58;

    /// L2 Coupler Type (PID 59)
    pub const L2_COUPLER_TYPE: u16 = 59;

    /// Hop Count (PID 61) - Hop count for router
    pub const HOP_COUNT: u16 = 61;

    /// Medium Type (PID 63)
    pub const MEDIUM: u16 = 63;

    /// Filter Table Use (PID 67) - Flag if filter table is in use
    pub const FILTER_TABLE_USE: u16 = 67;

    /// Temporary Device Address Filter Control (PID 69, AN195) - function
    /// property of a secondary router object by which a tool in the
    /// sub-segment has frames to itself passed on for a minute
    pub const TEMP_DA_FILTER_CONTROL: u16 = 69;

    /// PL110 System Broadcast Control (PID 104)
    pub const PL110_SBC_CONTROL: u16 = 104;

    /// PL110 DOA (PID 105)
    pub const PL110_DOA: u16 = 105;

    /// RF System Broadcast Control (PID 112)
    pub const RF_SBC_CONTROL: u16 = 112;

    /// IP System Broadcast Control (PID 120)
    pub const IP_SBC_CONTROL: u16 = 120;

    /// LK1 Sub Lock Config (PID 200) - Block configuration from subline
    pub const LK1_SUB_LOCK_CONFIG: u16 = 200;
}

/// IP Parameter Object PIDs (Object Type 11 / 0x0B).
pub mod ip {
    /// Project Installation ID (PID 51)
    pub const PROJECT_INSTALLATION_ID: u16 = 51;

    /// KNX Individual Address (PID 52)
    pub const KNX_INDIVIDUAL_ADDRESS: u16 = 52;

    /// Additional Individual Addresses (PID 53)
    pub const ADDITIONAL_INDIVIDUAL_ADDRESSES: u16 = 53;

    /// Current IP Assignment Method (PID 54)
    pub const CURRENT_IP_ASSIGNMENT_METHOD: u16 = 54;

    /// IP Assignment Method (PID 55)
    pub const IP_ASSIGNMENT_METHOD: u16 = 55;

    /// IP Capabilities (PID 56)
    pub const IP_CAPABILITIES: u16 = 56;

    /// Current IP Address (PID 57)
    pub const CURRENT_IP_ADDRESS: u16 = 57;

    /// Current Subnet Mask (PID 58)
    pub const CURRENT_SUBNET_MASK: u16 = 58;

    /// Current Default Gateway (PID 59)
    pub const CURRENT_DEFAULT_GATEWAY: u16 = 59;

    /// IP Address (PID 60)
    pub const IP_ADDRESS: u16 = 60;

    /// Subnet Mask (PID 61)
    pub const SUBNET_MASK: u16 = 61;

    /// Default Gateway (PID 62)
    pub const DEFAULT_GATEWAY: u16 = 62;

    /// DHCP/BootP Server (PID 63)
    pub const DHCP_BOOTP_SERVER: u16 = 63;

    /// MAC Address (PID 64)
    pub const MAC_ADDRESS: u16 = 64;

    /// System Setup Multicast Address (PID 65)
    pub const SYSTEM_SETUP_MULTICAST_ADDRESS: u16 = 65;

    /// Routing Multicast Address (PID 66)
    pub const ROUTING_MULTICAST_ADDRESS: u16 = 66;

    /// TTL (PID 67)
    pub const TTL: u16 = 67;

    /// KNXnet/IP Device Capabilities (PID 68)
    pub const KNXNETIP_DEVICE_CAPABILITIES: u16 = 68;

    /// KNXnet/IP Device State (PID 69)
    pub const KNXNETIP_DEVICE_STATE: u16 = 69;

    /// KNXnet/IP Routing Capabilities (PID 70)
    pub const KNXNETIP_ROUTING_CAPABILITIES: u16 = 70;

    /// Priority FIFO Enabled (PID 71)
    pub const PRIORITY_FIFO_ENABLED: u16 = 71;

    /// Queue Overflow to IP (PID 72)
    pub const QUEUE_OVERFLOW_TO_IP: u16 = 72;

    /// Queue Overflow to KNX (PID 73)
    pub const QUEUE_OVERFLOW_TO_KNX: u16 = 73;

    /// Message Transmitted to IP (PID 74)
    pub const MSG_TRANSMIT_TO_IP: u16 = 74;

    /// Message Transmitted to KNX (PID 75)
    pub const MSG_TRANSMIT_TO_KNX: u16 = 75;

    /// Friendly Name (PID 76)
    pub const FRIENDLY_NAME: u16 = 76;

    /// Routing Busy Wait Time (PID 78)
    pub const ROUTING_BUSY_WAIT_TIME: u16 = 78;

    /// Tunnelling Addresses (PID 79) - Reference to tunneling addresses
    pub const TUNNELLING_ADDRESSES: u16 = 79;

    /// Backbone Key (PID 91) - IP Security: Secure backbone key
    pub const BACKBONE_KEY: u16 = 91;

    /// Device Authentication Code (PID 92) - IP Security
    pub const DEVICE_AUTHENTICATION_CODE: u16 = 92;

    /// Password Hashes (PID 93) - IP Security
    pub const PASSWORD_HASHES: u16 = 93;

    /// Secured Service Families (PID 94) - IP Security
    pub const SECURED_SERVICE_FAMILIES: u16 = 94;

    /// Multicast Latency Tolerance (PID 95) - IP Security
    pub const MULTICAST_LATENCY_TOLERANCE: u16 = 95;

    /// Sync Latency Fraction (PID 96) - IP Security
    pub const SYNC_LATENCY_FRACTION: u16 = 96;

    /// Tunneling Users (PID 97) - IP Security
    pub const TUNNELING_USERS: u16 = 97;
}

/// Security Object PIDs (Object Type 17 / 0x11).
pub mod security {
    /// Security Mode (PID 51)
    pub const SECURITY_MODE: u16 = 51;

    /// P2P Key Table (PID 52)
    pub const P2P_KEY_TABLE: u16 = 52;

    /// Group Key Table (PID 53)
    pub const GROUP_KEY_TABLE: u16 = 53;

    /// Security Individual Address Table (PID 54)
    pub const SECURITY_INDIVIDUAL_ADDRESS_TABLE: u16 = 54;

    /// Security Failures Log (PID 55)
    pub const SECURITY_FAILURES_LOG: u16 = 55;

    /// Tool Key (PID 56)
    pub const TOOL_KEY: u16 = 56;

    /// Security Report (PID 57)
    pub const SECURITY_REPORT: u16 = 57;

    /// Security Report Control (PID 58)
    pub const SECURITY_REPORT_CONTROL: u16 = 58;

    /// Sequence Number Sending (PID 59)
    pub const SEQUENCE_NUMBER_SENDING: u16 = 59;

    /// Zone Key Table (PID 60)
    pub const ZONE_KEY_TABLE: u16 = 60;

    /// GO Security Flags (PID 61)
    pub const GO_SECURITY_FLAGS: u16 = 61;

    /// Test-only manufacturer-specific PID exposing the four 16-bit
    /// `PID_SECURITY_FAILURES_LOG` counters as a writable array, used by
    /// the Data Security conformance test 3.8.12.6 to set them to FFFFh
    /// before provoking errors and observing saturation.
    ///
    /// PDT_GENERIC_02, four elements (one per failure-type counter), R/W.
    /// Spec TSS J §3.8.12.6 says: "Set error counters to FFFFh (e.g. use
    /// manufacturer specific PID – e.g. PID = 203 in the KNX Secure
    /// Object with 4 Elements, each 16 Bits wide)".
    pub const TEST_FAILURE_COUNTERS: u16 = 203;

    /// Role Table (PID 62)
    pub const ROLE_TABLE: u16 = 62;

    /// Reconstruction Mode (PID 63)
    pub const RECONSTRUCTION_MODE: u16 = 63;

    /// PB Key Establish Request (PID 70)
    pub const PB_KEY_ESTABLISH_REQUEST: u16 = 70;

    /// PB Key Establish Response (PID 71)
    pub const PB_KEY_ESTABLISH_RESPONSE: u16 = 71;

    /// PB Security Confirm (PID 72)
    pub const PB_SECURITY_CONFIRM: u16 = 72;
}

/// LTE Address Routing Table Object PIDs (Object Type 7).
pub mod lte_routing_table {
    /// LTE Route Select (PID 51)
    pub const LTE_ROUTESELECT: u16 = 51;

    /// LTE Route Table (PID 52)
    pub const LTE_ROUTETABLE: u16 = 52;
}

/// cEMI Server Object PIDs (Object Type 8).
pub mod cemi_server {
    /// Medium Type (PID 51)
    pub const MEDIUM_TYPE: u16 = 51;

    /// Communication Mode (PID 52)
    pub const COMM_MODE: u16 = 52;

    /// Medium Availability (PID 53)
    pub const MEDIUM_AVAILABILITY: u16 = 53;

    /// Additional Information Types (PID 54)
    pub const ADD_INFO_TYPES: u16 = 54;

    /// Time Base (PID 55)
    pub const TIME_BASE: u16 = 55;

    /// cEMI Server SNA (PID 57)
    pub const CEMI_SERVER_SNA: u16 = 57;

    /// cEMI Server Device Address (PID 58)
    pub const CEMI_SERVER_DEVICE_ADDRESS: u16 = 58;

    /// BiBat Next Block (PID 59)
    pub const BIBAT_NEXTBLOCK: u16 = 59;

    /// RF Mode Select (PID 60)
    pub const RF_MODE_SELECT: u16 = 60;

    /// RF Mode Support (PID 61)
    pub const RF_MODE_SUPPORT: u16 = 61;

    /// RF Filtering Mode Select (PID 62)
    pub const RF_FILTERING_MODE_SELECT: u16 = 62;

    /// RF Filtering Mode Support (PID 63)
    pub const RF_FILTERING_MODE_SUPPORT: u16 = 63;

    /// Communication Modes Supported (PID 64)
    pub const COMM_MODES_SUPPORTED: u16 = 64;

    /// Filtering Mode Support (PID 65)
    pub const FILTERING_MODE_SUPPORT: u16 = 65;

    /// Filtering Mode Select (PID 66)
    pub const FILTERING_MODE_SELECT: u16 = 66;

    /// Maximum Interface APDU Length (PID 68)
    pub const MAX_INTERFACE_APDU_LENGTH: u16 = 68;

    /// Maximum Local APDU Length (PID 69)
    pub const MAX_LOCAL_APDU_LENGTH: u16 = 69;
}

/// Polling Master Object PIDs (Object Type 10).
pub mod polling_master {
    /// Polling State (PID 51)
    pub const POLLING_STATE: u16 = 51;

    /// Polling Slave Address (PID 52)
    pub const POLLING_SLAVE_ADDR: u16 = 52;

    /// Poll Cycle (PID 53)
    pub const POLL_CYCLE: u16 = 53;
}

/// PIDs of the RF Medium Object (Object Type 19 / 0x13), per KNX
/// 03/05/01 §4.15.
pub mod rf {
    /// RF Multi Type (PID 51). 1-octet device mode that a full download
    /// writes: 00h for a KNX RF Ready device, 01h for an RF Multi device.
    /// A Ready device may lack the property.
    pub const RF_MULTI_TYPE: u16 = 51;

    /// Bidirectional Mode Time-out (PID 60). `PDT_FUNCTION` (03/05/01
    /// §4.15.10): the command carries the seconds the device is to stay
    /// in bidirectional mode, and the answer the longest it can and what
    /// is left. A device that receives slowly in RF Multi takes it as the
    /// time to receive fast (AN202).
    pub const RF_BIDIR_TIMEOUT: u16 = 60;

    /// RF Domain Address (PID 56). 6-octet `PDT_Generic06`, non-volatile,
    /// mandatory in the RF Medium Object (03/05/01 §4.15.8). Holds the
    /// installation's Domain Address used for frame filtering and as the
    /// block-1 `SN/DoA` field of domain-addressed transmissions.
    pub const RF_DOMAIN_ADDRESS: u16 = 56;

    /// RF Retransmitter Flag (PID 57). 1-bit `PDT_Binary_Information`
    /// controlling whether the device repeats received RF frames
    /// (03/05/01 §4.15.9). Stored but not yet acted upon.
    pub const RF_RETRANSMITTER: u16 = 57;

    /// RF Multi Physical Features (PID 52)
    pub const RF_MULTI_PHYSICAL_FEATURES: u16 = 52;

    /// RF Multi Call Channel (PID 53)
    pub const RF_MULTI_CALL_CHANNEL: u16 = 53;

    /// RF Multi Object Link (PID 54)
    pub const RF_MULTI_OBJECT_LINK: u16 = 54;

    /// RF Multi Extended GA Repeated (PID 55)
    pub const RF_MULTI_EXT_GA_REPEATED: u16 = 55;

    /// RF Diagnostic SA Filter Table (PID 61)
    pub const RF_DIAG_SA_FILTER_TABLE: u16 = 61;

    /// RF Diagnostic Quality Table (PID 62)
    pub const RF_DIAG_QUALITY_TABLE: u16 = 62;

    /// RF Diagnostic Probe (PID 63)
    pub const RF_DIAG_PROBE: u16 = 63;

    /// Transmission Mode (PID 70)
    pub const TRANSMISSION_MODE: u16 = 70;

    /// Reception Mode (PID 71)
    pub const RECEPTION_MODE: u16 = 71;

    /// Test Signal (PID 72)
    pub const TEST_SIGNAL: u16 = 72;

    /// Fast Acknowledge (PID 73)
    pub const FAST_ACK: u16 = 73;

    /// Fast Acknowledge Activate (PID 74)
    pub const FAST_ACK_ACTIVATE: u16 = 74;

    /// RF Types Supported (PID 75)
    pub const RF_TYPES_SUPPORTED: u16 = 75;
}

/// Wire identifiers of the Property Data Types (PDT) that BCU-era
/// property descriptions carry (03/05/01 §4.10, the type octet of
/// `A_PropertyDescription_Response`). The same identifiers appear as
/// the const parameter of the `PropertyData` aliases in
/// [`crate::dpt`] (`PDT_Control`, `PDT_UnsignedInt`, …); these plain
/// `u8` names exist for code that assembles the descriptor octet
/// directly. The numbers are those of
/// [`PropertyDataType`](crate::pdt::PropertyDataType), the one table of
/// them.
pub mod pdt {
    use crate::pdt::PropertyDataType;

    /// `PDT_CONTROL` — the write-triggers-action control types
    /// (`PID_LOAD_STATE_CONTROL`, `PID_RUN_STATE_CONTROL`).
    pub const CONTROL: u8 = PropertyDataType::CONTROL.0;

    /// `PDT_UNSIGNED_CHAR` — unsigned 8-bit integer.
    pub const UNSIGNED_CHAR: u8 = PropertyDataType::UNSIGNED_CHAR.0;

    /// `PDT_UNSIGNED_INT` — unsigned 16-bit integer, big-endian.
    pub const UNSIGNED_INT: u8 = PropertyDataType::UNSIGNED_INT.0;

    /// `PDT_UNSIGNED_LONG` — unsigned 32-bit integer, big-endian.
    pub const UNSIGNED_LONG: u8 = PropertyDataType::UNSIGNED_LONG.0;
}

/// Bits of `PID_DEVICE_CONTROL` (03/05/01 §4.2.14, Table 11). Bits
/// 4..7 are reserved; the device resets the whole octet to 00h on
/// start-up.
pub mod device_control {
    /// Bit 0: the user program stopped for an internal reason (e.g. a
    /// wrong PEI type).
    pub const USER_STOPPED: u8 = 0x01;

    /// Bit 1: a frame has been received carrying the device's own
    /// individual address as its source — an address duplication.
    pub const ADDRESS_DUPLICATION: u8 = 0x02;

    /// Bit 2: verify mode — memory-write services are answered with a
    /// response echoing the written bytes.
    pub const VERIFY_MODE: u8 = 0x04;

    /// Bit 3: safe state on.
    pub const SAFE_STATE: u8 = 0x08;
}

// ============================================================================
// Names
// ============================================================================

/// The name the standard gives property `property_id` of an object of type
/// `object_type`, such as `PID_LOAD_STATE_CONTROL` (03/07/03 Tables 3 and 4,
/// 03/05/01 §4 and §6.3).
///
/// Properties 1 to 50 mean the same in every object. Above that a number has
/// another meaning in each type of object, so `None` for the type leaves
/// those without a name.
pub fn name(object_type: Option<InterfaceObjectType>, property_id: u16) -> Option<&'static str> {
    let general = match property_id {
        OBJECT_TYPE => "PID_OBJECT_TYPE",
        OBJECT_NAME => "PID_OBJECT_NAME",
        SEMAPHOR => "PID_SEMAPHOR",
        GROUP_OBJECT_REFERENCE => "PID_GROUP_OBJECT_REFERENCE",
        LOAD_STATE_CONTROL => "PID_LOAD_STATE_CONTROL",
        RUN_STATE_CONTROL => "PID_RUN_STATE_CONTROL",
        TABLE_REFERENCE => "PID_TABLE_REFERENCE",
        SERVICE_CONTROL => "PID_SERVICE_CONTROL",
        FIRMWARE_REVISION => "PID_FIRMWARE_REVISION",
        SERVICES_SUPPORTED => "PID_SERVICES_SUPPORTED",
        SERIAL_NUMBER => "PID_SERIAL_NUMBER",
        MANUFACTURER_ID => "PID_MANUFACTURER_ID",
        PROGRAM_VERSION => "PID_PROGRAM_VERSION",
        DEVICE_CONTROL => "PID_DEVICE_CONTROL",
        ORDER_INFO => "PID_ORDER_INFO",
        PEI_TYPE => "PID_PEI_TYPE",
        PORT_CONFIGURATION => "PID_PORT_CONFIGURATION",
        POLL_GROUP_SETTINGS => "PID_POLL_GROUP_SETTINGS",
        MANUFACTURER_DATA => "PID_MANUFACTURER_DATA",
        ENABLE => "PID_ENABLE",
        DESCRIPTION => "PID_DESCRIPTION",
        FILE => "PID_FILE",
        TABLE => "PID_TABLE",
        ENROL => "PID_ENROL",
        VERSION => "PID_VERSION",
        GROUP_OBJECT_LINK => "PID_GROUP_OBJECT_LINK",
        MCB_TABLE => "PID_MCB_TABLE",
        ERROR_CODE => "PID_ERROR_CODE",
        OBJECT_INDEX => "PID_OBJECT_INDEX",
        DOWNLOAD_COUNTER => "PID_DOWNLOAD_COUNTER",
        _ => return name_in_object(object_type?, property_id),
    };

    Some(general)
}

/// Whether a property has keys or passwords (03/05/01 §4 and §6.3), which are
/// not to be shown or kept.
pub fn is_secret(object_type: Option<InterfaceObjectType>, property_id: u16) -> bool {
    match object_type {
        Some(InterfaceObjectType::Security) => matches!(
            property_id,
            security::P2P_KEY_TABLE | security::GROUP_KEY_TABLE | security::TOOL_KEY | security::ZONE_KEY_TABLE
        ),
        Some(InterfaceObjectType::IPParameter) => {
            matches!(property_id, ip::BACKBONE_KEY | ip::DEVICE_AUTHENTICATION_CODE | ip::PASSWORD_HASHES)
        }
        _ => false,
    }
}

/// The names of properties whose number depends on the type of the object.
fn name_in_object(object_type: InterfaceObjectType, property_id: u16) -> Option<&'static str> {
    let name = match object_type {
        InterfaceObjectType::Device => match property_id {
            device::ROUTING_COUNT => "PID_ROUTING_COUNT",
            device::MAX_RETRY_COUNT => "PID_MAX_RETRY_COUNT",
            device::ERROR_FLAGS => "PID_ERROR_FLAGS",
            device::PROGMODE => "PID_PROGMODE",
            device::PRODUCT_ID => "PID_PRODUCT_ID",
            device::MAX_APDU_LENGTH => "PID_MAX_APDU_LENGTH",
            device::SUBNET_ADDRESS => "PID_SUBNET_ADDR",
            device::DEVICE_ADDRESS => "PID_DEVICE_ADDR",
            device::CONFIG_LINK => "PID_PB_CONFIG",
            device::ADDR_REPORT => "PID_ADDR_REPORT",
            device::ADDR_CHECK => "PID_ADDR_CHECK",
            device::OBJECT_VALUE => "PID_OBJECT_VALUE",
            device::OBJECT_LINK => "PID_OBJECTLINK",
            device::APPLICATION => "PID_APPLICATION",
            device::PARAMETER => "PID_PARAMETER",
            device::OBJECT_ADDRESS => "PID_OBJECTADDRESS",
            device::PSU_TYPE => "PID_PSU_TYPE",
            device::PSU_STATUS => "PID_PSU_STATUS",
            device::PSU_ENABLE => "PID_PSU_ENABLE",
            device::DOMAIN_ADDRESS => "PID_DOMAIN_ADDRESS",
            device::IO_LIST => "PID_IO_LIST",
            device::MGT_DESCRIPTOR => "PID_MGT_DESCRIPTOR_01",
            device::PL110_PARAM => "PID_PL110_PARAM",
            device::RF_REPEAT_COUNTER => "PID_RF_REPEAT_COUNTER",
            device::RECEIVE_BLOCK_TABLE => "PID_RECEIVE_BLOCK_TABLE",
            device::RANDOM_PAUSE_TABLE => "PID_RANDOM_PAUSE_TABLE",
            device::RECEIVE_BLOCK_NR => "PID_RECEIVE_BLOCK_NR",
            device::HARDWARE_TYPE => "PID_HARDWARE_TYPE",
            device::RETRANSMITTER_NUMBER => "PID_RETRANSMITTER_NUMBER",
            device::SERIAL_NR_TABLE => "PID_SERIAL_NR_TABLE",
            device::BIBAT_MASTER_ADDRESS => "PID_BIBAT_MASTER_ADDRESS",
            device::RF_DOMAIN_ADDRESS_LEGACY => "PID_RF_DOMAIN_ADDRESS",
            device::DEVICE_DESCRIPTOR => "PID_DEVICE_DESCRIPTOR",
            device::METERING_FILTER_TABLE => "PID_METERING_FILTER_TABLE",
            device::GROUP_TELEGR_RATE_LIMIT_TIME_BASE => "PID_GROUP_TELEGR_RATE_LIMIT_TIME_BASE",
            device::GROUP_TELEGR_RATE_LIMIT_NO_OF_TELEGR => "PID_GROUP_TELEGR_RATE_LIMIT_NO_OF_TELEGR",
            device::FEATURES_SUPPORTED => "PID_FEATURES_SUPPORTED",
            _ => return None,
        },
        InterfaceObjectType::AddressTable => match property_id {
            address_table::EXT_FRAMEFORMAT => "PID_EXT_FRAMEFORMAT",
            address_table::MAX_ADDRTAB1 => "PID_ADDRTAB1",
            address_table::GROUP_RESPONSER_TABLE => "PID_GROUP_RESPONSER_TABLE",
            _ => return None,
        },
        InterfaceObjectType::ApplicationProgram => match property_id {
            application::PARAM_REFERENCE => "PID_PARAM_REFERENCE",
            application::OPERATION_MODE => "PID_OPERATION_MODE",
            _ => return None,
        },
        InterfaceObjectType::GroupObjectTable => match property_id {
            group_object::GO_DIAGNOSTICS => "PID_GO_DIAGNOSTICS",
            _ => return None,
        },
        InterfaceObjectType::PollingMaster => match property_id {
            polling_master::POLLING_STATE => "PID_POLLING_STATE",
            polling_master::POLLING_SLAVE_ADDR => "PID_POLLING_SLAVE_ADDR",
            polling_master::POLL_CYCLE => "PID_POLL_CYCLE",
            _ => return None,
        },
        InterfaceObjectType::Router => match property_id {
            router::LINE_STATUS => "PID_MEDIUM_STATUS",
            router::MAIN_LCCONFIG => "PID_MAIN_LCCONFIG",
            router::SUB_LCCONFIG => "PID_SUB_LCCONFIG",
            router::MAIN_LCGRPCONFIG => "PID_MAIN_LCGRPCONFIG",
            router::SUB_LCGRPCONFIG => "PID_SUB_LCGRPCONFIG",
            router::ROUTE_TABLE_CONTROL => "PID_ROUTETABLE_CONTROL",
            router::COUPLER_SERVICES_CONTROL => "PID_COUPL_SERV_CONTROL",
            router::MAX_APDU_LENGTH_ROUTER => "PID_MAX_APDU_LENGTH",
            router::L2_COUPLER_TYPE => "PID_L2_COUPLER_TYPE",
            router::HOP_COUNT => "PID_HOP_COUNT",
            router::MEDIUM => "PID_MEDIUM",
            router::FILTER_TABLE_USE => "PID_FILTER_TABLE_USE",
            router::PL110_SBC_CONTROL => "PID_PL110_SBC_CONTROL",
            router::PL110_DOA => "PID_PL110_DOA",
            router::RF_SBC_CONTROL => "PID_RF_SBC_CONTROL",
            router::IP_SBC_CONTROL => "PID_IP_SBC_CONTROL",
            _ => return None,
        },
        InterfaceObjectType::LTEAddressRoutingTable => match property_id {
            lte_routing_table::LTE_ROUTESELECT => "PID_LTE_ROUTESELECT",
            lte_routing_table::LTE_ROUTETABLE => "PID_LTE_ROUTETABLE",
            _ => return None,
        },
        InterfaceObjectType::CEMIServer => match property_id {
            cemi_server::MEDIUM_TYPE => "PID_MEDIUM_TYPE",
            cemi_server::COMM_MODE => "PID_COMM_MODE",
            cemi_server::MEDIUM_AVAILABILITY => "PID_MEDIUM_AVAILABILITY",
            cemi_server::ADD_INFO_TYPES => "PID_ADD_INFO_TYPES",
            cemi_server::TIME_BASE => "PID_TIME_BASE",
            cemi_server::CEMI_SERVER_SNA => "PID_CEMI_SERVER_SNA",
            cemi_server::CEMI_SERVER_DEVICE_ADDRESS => "PID_CEMI_SERVER_DEVICE_ADDRESS",
            cemi_server::BIBAT_NEXTBLOCK => "PID_BIBAT_NEXTBLOCK",
            cemi_server::RF_MODE_SELECT => "PID_RF_MODE_SELECT",
            cemi_server::RF_MODE_SUPPORT => "PID_RF_MODE_SUPPORT",
            cemi_server::RF_FILTERING_MODE_SELECT => "PID_RF_FILTERING_MODE_SELECT",
            cemi_server::RF_FILTERING_MODE_SUPPORT => "PID_RF_FILTERING_MODE_SUPPORT",
            cemi_server::COMM_MODES_SUPPORTED => "PID_COMM_MODES_SUPPORTED",
            cemi_server::FILTERING_MODE_SUPPORT => "PID_FILTERING_MODE_SUPPORT",
            cemi_server::FILTERING_MODE_SELECT => "PID_FILTERING_MODE_SELECT",
            cemi_server::MAX_INTERFACE_APDU_LENGTH => "PID_MAX_INTERFACE_APDU_LENGTH",
            cemi_server::MAX_LOCAL_APDU_LENGTH => "PID_MAX_LOCAL_APDU_LENGTH",
            _ => return None,
        },
        InterfaceObjectType::IPParameter => match property_id {
            ip::PROJECT_INSTALLATION_ID => "PID_PROJECT_INSTALLATION_ID",
            ip::KNX_INDIVIDUAL_ADDRESS => "PID_KNX_INDIVIDUAL_ADDRESS",
            ip::ADDITIONAL_INDIVIDUAL_ADDRESSES => "PID_ADDITIONAL_INDIVIDUAL_ADDRESSES",
            ip::CURRENT_IP_ASSIGNMENT_METHOD => "PID_CURRENT_IP_ASSIGNMENT_METHOD",
            ip::IP_ASSIGNMENT_METHOD => "PID_IP_ASSIGNMENT_METHOD",
            ip::IP_CAPABILITIES => "PID_IP_CAPABILITIES",
            ip::CURRENT_IP_ADDRESS => "PID_CURRENT_IP_ADDRESS",
            ip::CURRENT_SUBNET_MASK => "PID_CURRENT_SUBNET_MASK",
            ip::CURRENT_DEFAULT_GATEWAY => "PID_CURRENT_DEFAULT_GATEWAY",
            ip::IP_ADDRESS => "PID_IP_ADDRESS",
            ip::SUBNET_MASK => "PID_SUBNET_MASK",
            ip::DEFAULT_GATEWAY => "PID_DEFAULT_GATEWAY",
            ip::DHCP_BOOTP_SERVER => "PID_DHCP_BOOTP_SERVER",
            ip::MAC_ADDRESS => "PID_MAC_ADDRESS",
            ip::SYSTEM_SETUP_MULTICAST_ADDRESS => "PID_SYSTEM_SETUP_MULTICAST_ADDRESS",
            ip::ROUTING_MULTICAST_ADDRESS => "PID_ROUTING_MULTICAST_ADDRESS",
            ip::TTL => "PID_TTL",
            ip::KNXNETIP_DEVICE_CAPABILITIES => "PID_KNXNETIP_DEVICE_CAPABILITIES",
            ip::KNXNETIP_DEVICE_STATE => "PID_KNXNETIP_DEVICE_STATE",
            ip::KNXNETIP_ROUTING_CAPABILITIES => "PID_KNXNETIP_ROUTING_CAPABILITIES",
            ip::PRIORITY_FIFO_ENABLED => "PID_PRIORITY_FIFO_ENABLED",
            ip::QUEUE_OVERFLOW_TO_IP => "PID_QUEUE_OVERFLOW_TO_IP",
            ip::QUEUE_OVERFLOW_TO_KNX => "PID_QUEUE_OVERFLOW_TO_KNX",
            ip::MSG_TRANSMIT_TO_IP => "PID_MSG_TRANSMIT_TO_IP",
            ip::MSG_TRANSMIT_TO_KNX => "PID_MSG_TRANSMIT_TO_KNX",
            ip::FRIENDLY_NAME => "PID_FRIENDLY_NAME",
            ip::ROUTING_BUSY_WAIT_TIME => "PID_ROUTING_BUSY_WAIT_TIME",
            ip::TUNNELLING_ADDRESSES => "PID_TUNNELLING_ADDRESSES",
            ip::BACKBONE_KEY => "PID_BACKBONE_KEY",
            ip::DEVICE_AUTHENTICATION_CODE => "PID_DEVICE_AUTHENTICATION_CODE",
            ip::PASSWORD_HASHES => "PID_PASSWORD_HASHES",
            ip::SECURED_SERVICE_FAMILIES => "PID_SECURED_SERVICE_FAMILIES",
            ip::MULTICAST_LATENCY_TOLERANCE => "PID_MULTICAST_LATENCY_TOLERANCE",
            ip::SYNC_LATENCY_FRACTION => "PID_SYNC_LATENCY_FRACTION",
            ip::TUNNELING_USERS => "PID_TUNNELLING_USERS",
            _ => return None,
        },
        InterfaceObjectType::Security => match property_id {
            security::SECURITY_MODE => "PID_SECURITY_MODE",
            security::P2P_KEY_TABLE => "PID_P2P_KEY_TABLE",
            security::GROUP_KEY_TABLE => "PID_GRP_KEY_TABLE",
            security::SECURITY_INDIVIDUAL_ADDRESS_TABLE => "PID_SECURITY_INDIVIDUAL_ADDRESS_TABLE",
            security::SECURITY_FAILURES_LOG => "PID_SECURITY_FAILURES_LOG",
            security::TOOL_KEY => "PID_TOOL_KEY",
            security::SECURITY_REPORT => "PID_SECURITY_REPORT",
            security::SECURITY_REPORT_CONTROL => "PID_SECURITY_REPORT_CONTROL",
            security::SEQUENCE_NUMBER_SENDING => "PID_SEQUENCE_NUMBER_SENDING",
            security::ZONE_KEY_TABLE => "PID_ZONE_KEY_TABLE",
            security::GO_SECURITY_FLAGS => "PID_GO_SECURITY_FLAGS",
            security::ROLE_TABLE => "PID_ROLE_TABLE",
            _ => return None,
        },
        InterfaceObjectType::RFMedium => match property_id {
            rf::RF_MULTI_TYPE => "PID_RF_MULTI_TYPE",
            rf::RF_MULTI_PHYSICAL_FEATURES => "PID_RF_MULTI_PHYSICAL_FEATURES",
            rf::RF_MULTI_CALL_CHANNEL => "PID_RF_MULTI_CALL_CHANNEL",
            rf::RF_MULTI_OBJECT_LINK => "PID_RF_MULTI_OBJECT_LINK",
            rf::RF_MULTI_EXT_GA_REPEATED => "PID_RF_MULTI_EXT_GA_REPEATED",
            rf::RF_DOMAIN_ADDRESS => "PID_RF_DOMAIN_ADDRESS",
            rf::RF_RETRANSMITTER => "PID_RF_RETRANSMITTER",
            rf::RF_BIDIR_TIMEOUT => "PID_RF_BIDIR_TIMEOUT",
            rf::RF_DIAG_SA_FILTER_TABLE => "PID_RF_DIAG_SA_FILTER_TABLE",
            rf::RF_DIAG_QUALITY_TABLE => "PID_RF_DIAG_QUALITY_TABLE",
            rf::RF_DIAG_PROBE => "PID_RF_DIAG_PROBE",
            rf::TRANSMISSION_MODE => "PID_TRANSMISSION_MODE",
            rf::RECEPTION_MODE => "PID_RECEPTION_MODE",
            rf::TEST_SIGNAL => "PID_TEST_SIGNAL",
            rf::FAST_ACK => "PID_FAST_ACK",
            rf::FAST_ACK_ACTIVATE => "PID_FAST_ACK_ACTIVATE",
            rf::RF_TYPES_SUPPORTED => "PID_RF_TYPES_SUPPORTED",
            _ => return None,
        },
        _ => return None,
    };

    Some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_above_50_needs_the_type_of_the_object() {
        assert_eq!(name(None, 5), Some("PID_LOAD_STATE_CONTROL"));
        assert_eq!(name(Some(InterfaceObjectType::Security), 5), Some("PID_LOAD_STATE_CONTROL"));

        assert_eq!(name(None, 56), None);
        assert_eq!(name(Some(InterfaceObjectType::Device), 56), Some("PID_MAX_APDU_LENGTH"));
        assert_eq!(name(Some(InterfaceObjectType::Security), 56), Some("PID_TOOL_KEY"));
        assert_eq!(name(Some(InterfaceObjectType::Other(0x1234)), 56), None);
    }
}
