//! In-memory KNX message representation shared across protocol layers.
//!
//! The module defines service primitives and typed access to the common message
//! buffer layout. APDU payload codecs and medium-specific wire encodings live in
//! their respective sibling modules.

use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};

use crate::AccessSource;
use crate::address::{GroupAddress, IndividualAddress};
use crate::encoding::cemi::{cemi_to_knx_message, write_cemi_header};
use crate::messages::buffers::MessageBuffer;
use crate::messages::error::ParseError;

/// Offsets to fields in the KNX message buffers
pub mod offsets {
    pub const MSG_CONTROL: usize = 0;
    pub const MSG_SOURCE_ADDR: usize = 1;
    pub const MSG_DEST_ADDR: usize = 3;
    pub const MSG_CONN_NR: usize = MSG_DEST_ADDR;
    pub const MSG_NPDU: usize = 5;
    pub const MSG_ADDR_TYPE: usize = 5; // address type (bit 7)
    pub const MSG_ROUTE_CNT: usize = 5; // routing count (bit 4-6)
    pub const MSG_TPCI: usize = 6;
    pub const MSG_APCI: usize = 6;
    pub const MSG_APDU: usize = 8;
}

/// Maximum internal-format `msg_len` allowed for an outgoing response
/// at the given wire APDU ceiling.
///
/// `max_apdu_length` is the NPDU length-field value (spec 03/05/01
/// §4.3.7) — the NPDU on the wire is `TPCI + APDU`, encoded as
/// `total_wire_bytes − 1`. The internal-format frame adds the 6-byte
/// frame header (offset `MSG_TPCI`), so the corresponding internal
/// `msg_len` ceiling is `MSG_TPCI + 1 + max_apdu_length`.
///
/// When `secure_envelope` is `true`, the ceiling shrinks by
/// [`apdu::secure::OVERHEAD`](crate::messages::apdu::secure::OVERHEAD)
/// to leave room for the KNX Data Secure envelope the outgoing frame
/// will carry (spec 03/03/07 Annex C.1.1).
///
/// Used by AL handlers to compare their `Response::msg_len(n)`
/// directly against the ceiling without redoing the header-offset
/// math at each call site.
pub const fn max_outgoing_msg_len(max_apdu_length: u16, secure_envelope: bool) -> usize {
    use crate::messages::apdu::secure::OVERHEAD;
    use crate::messages::knx::offsets::MSG_TPCI;
    let apdu = max_apdu_length as usize;
    let apdu = if secure_envelope { apdu.saturating_sub(OVERHEAD) } else { apdu };
    MSG_TPCI + 1 + apdu
}

create_protocol_enum!(
    /// KNX service types
    #[derive(Eq, PartialEq, Copy, Clone)]
    #[allow(non_camel_case_types)]
    pub enum ServiceType: u8 {
        L_Data_Req,                 0x11,   "L_Data.req";
        L_Data_Ind,                 0x29,   "L_Data.ind";
        L_Data_Con,                 0x2e,   "L_Data.con";
        N_GroupData_Req,            0x22,   "N_GroupData.req";
        N_GroupData_Ind,            0x3a,   "N_GroupData.ind";
        N_GroupData_Con,            0x3e,   "N_GroupData.con";
        N_Data_Req,                 0x21,   "N_Data.req";
        N_Data_Ind,                 0x49,   "N_Data.ind";
        N_Data_Con,                 0x4e,   "N_Data.con";
        N_Broadcast_Req,            0x2c,   "N_Broadcast.req";
        N_Broadcast_Ind,            0x4d,   "N_Broadcast.ind";
        N_Broadcast_Con,            0x4f,   "N_Broadcast.con";
        N_SystemBroadcast_Req,      0x27,   "N_SystemBroadcast.req";
        N_SystemBroadcast_Ind,      0x48,   "N_SystemBroadcast.ind";
        N_SystemBroadcast_Con,      0x45,   "N_SystemBroadcast.con";
        T_Data_Req,                 0x41,   "T_Data.req";
        T_Data_Ind,                 0x89,   "T_Data.ind";
        T_Data_Con,                 0x8e,   "T_Data.con";
        T_GroupData_Req,            0x32,   "T_GroupData.req";
        T_GroupData_Ind,            0x7a,   "T_GroupData.ind";
        T_GroupData_Con,            0x7e,   "T_GroupData.con";
        T_Broadcast_Req,            0x4c,   "T_Broadcast.req";
        T_Broadcast_Ind,            0x8d,   "T_Broadcast.ind";
        T_Broadcast_Con,            0x8f,   "T_Broadcast.con";
        T_SystemBroadcast_Req,      0x47,   "T_SystemBroadcast.req";
        T_SystemBroadcast_Ind,      0x98,   "T_SystemBroadcast.ind";
        T_SystemBroadcast_Con,      0x95,   "T_SystemBroadcast.con";
        T_DataUnack_Req,            0x4a,   "T_DataUnack.req";
        T_DataUnack_Ind,            0x94,   "T_DataUnack.ind";
        T_DataUnack_Con,            0x9c,   "T_DataUnack.con";
        T_Connect_Req,              0x43,   "T_Connect.req";
        T_Connect_Ind,              0x85,   "T_Connect.ind";
        T_Connect_Con,              0x86,   "T_Connect.con";
        T_Disconnect_Req,           0x44,   "T_Disconnect.req";
        T_Disconnect_Ind,           0x87,   "T_Disconnect.ind";
        T_Disconnect_Con,           0x88,   "T_Disconnect.con";
        _,                                  "Unknown service type 0x{:x}";
    }
);

impl ServiceType {
    /// Convert a request service type to its confirmation variant.
    ///
    /// This is used when building confirmation messages in response to requests.
    /// For non-request types (indications, confirmations, or unknown), returns self unchanged.
    ///
    /// # Examples
    /// ```ignore
    /// assert_eq!(ServiceType::T_Data_Req.to_confirmation(), ServiceType::T_Data_Con);
    /// assert_eq!(ServiceType::N_GroupData_Req.to_confirmation(), ServiceType::N_GroupData_Con);
    /// ```
    pub fn to_confirmation(self) -> ServiceType {
        match self {
            // Link layer
            ServiceType::L_Data_Req => ServiceType::L_Data_Con,
            // Network layer
            ServiceType::N_Data_Req => ServiceType::N_Data_Con,
            ServiceType::N_GroupData_Req => ServiceType::N_GroupData_Con,
            ServiceType::N_Broadcast_Req => ServiceType::N_Broadcast_Con,
            ServiceType::N_SystemBroadcast_Req => ServiceType::N_SystemBroadcast_Con,
            // Transport layer
            ServiceType::T_Data_Req => ServiceType::T_Data_Con,
            ServiceType::T_GroupData_Req => ServiceType::T_GroupData_Con,
            ServiceType::T_Broadcast_Req => ServiceType::T_Broadcast_Con,
            ServiceType::T_SystemBroadcast_Req => ServiceType::T_SystemBroadcast_Con,
            ServiceType::T_DataUnack_Req => ServiceType::T_DataUnack_Con,
            ServiceType::T_Connect_Req => ServiceType::T_Connect_Con,
            ServiceType::T_Disconnect_Req => ServiceType::T_Disconnect_Con,
            // Already a confirmation, indication, or unknown - panic
            _ => panic!("Cannot convert non-request service type {:?} to confirmation", self),
        }
    }
}

create_protocol_enum!(
    /// Priority levels
    #[derive(Eq, PartialEq, Copy, Clone)]
    pub enum Priority: u8 {
        System,                     0,      "System";
        High,                       1,      "High";
        Alarm,                      2,      "Alarm";
        Low,                        3,      "Low";
        _,                                  "Unknown priority 0x{:x}";
    }
);

#[derive(Debug, Eq, PartialEq, Copy, Clone)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Tpci {
    DataBroadcast,
    DataSystemBroadcast,
    DataGroup,
    //DataTagGroup,
    DataIndividual,
    DataConnected(u8),
    Connect,
    Disconnect,
    Ack(u8),
    Nack(u8),
}

/// Destination address types
#[derive(Debug, Eq, PartialEq, Copy, Clone)]
pub enum DestinationAddress {
    Individual(IndividualAddress),
    Group(GroupAddress),
    Broadcast,
    SystemBroadcast,
    /// TSAP-based addressing for group communication. The connection number
    /// occupies the destination address bytes and is resolved by the transport
    /// layer to a real group address via the address table.
    ConnectionNr(u16),
}

create_protocol_enum!(
    /// APCI codes
    ///
    /// This uses an internal coding scheme which is converted to the actual
    /// codes in the `get_apci_code` and `set_apci_code` methods.
    ///
    /// The code itself is just the lower 6 bits, the upper 2 bits are used fo
    /// a category which is then blown up to the remaining 4 bits in the encoded
    /// message. They are also weirdly split among multiple bytes - see spec. 03/03/07
    ///
    /// 0000 xxxx   - Short APCI codes (opcode is only the lower 4 bits)
    /// 01xx xxxx   - Extended APCI codes
    /// 10xx xxxx   - User APCI codes
    /// 11xx xxxx   - Escaped APCI codes
    #[derive(Eq, PartialEq, Copy, Clone)]
    pub enum ApciCode: u8 {
        GroupValueRead,             0,      "A_GroupValue_Read";
        GroupValueResponse,         1,      "A_GroupValue_Response";
        GroupValueWrite,            2,      "A_GroupValue_Write";
        IndividualAddressWrite,     3,      "A_IndividualAddress_Write";
        IndividualAddressRead,      4,      "A_IndividualAddress_Read";
        IndividualAddressResponse,  5,      "A_IndividualAddress_Response";
        AdcRead,                    6,      "A_ADC_Read";
        AdcResponse,                7,      "A_ADC_Response";
        MemoryRead,                 8,      "A_Memory_Read";
        MemoryReadResponse,         9,      "A_Memory_Response";
        MemoryWrite,                0x0a,   "A_Memory_Write";
        UserMessage,                0x0b,   "A_UserMsg";
        DeviceDescriptorRead,       0x0c,   "A_DeviceDescriptor_Read";
        DeviceDescriptorResponse,   0x0d,   "A_DeviceDescriptor_Response";
        Restart,                    0x0e,   "A_Restart";
        Escape,                     0x0f,   "A_Escape";

        SystemNetworkParameterRead,     0x48,   "A_SystemNetworkParameter_Read";
        SystemNetworkParameterResponse, 0x49,   "A_SystemNetworkParameter_Response";
        SystemNetworkParameterWrite,    0x4a,   "A_SystemNetworkParameter_Write";

        // Extended property services (AN163). Wire bytes: 0x01C8–0x01D1.
        // Decoded via apci_raw=7 branch with & 0x7F mask, so stored codes
        // are the low 7 bits of the wire byte.
        PropertyExtValueRead,           0x4c,   "A_PropertyExtValue_Read";
        PropertyExtValueResponse,       0x4d,   "A_PropertyExtValue_Response";
        PropertyExtValueWriteCon,       0x4e,   "A_PropertyExtValue_WriteCon";
        PropertyExtValueWriteConRes,    0x4f,   "A_PropertyExtValue_WriteConRes";
        PropertyExtValueWriteUnCon,     0x50,   "A_PropertyExtValue_WriteUnCon";
        PropertyExtValueInfoReport,     0x51,   "A_PropertyExtValue_InfoReport";
        // Extended function property services (AN163). Wire: 0x01D4–0x01D6.
        PropertyExtDescriptionRead,     0x52,   "A_PropertyExtDescription_Read";
        PropertyExtDescriptionResponse, 0x53,   "A_PropertyExtDescription_Response";
        MemoryExtendedWrite,            0x7b,   "A_MemoryExtended_Write";
        MemoryExtendedWriteResponse,    0x7c,   "A_MemoryExtended_WriteResponse";
        MemoryExtendedRead,             0x7d,   "A_MemoryExtended_Read";
        MemoryExtendedReadResponse,     0x7e,   "A_MemoryExtended_ReadResponse";
        FunctionPropertyExtCommand,     0x54,   "A_FunctionPropertyExtCommand";
        FunctionPropertyExtStateRead,   0x55,   "A_FunctionPropertyExtState_Read";
        FunctionPropertyExtStateResponse, 0x56, "A_FunctionPropertyExtState_Response";

        UserMemoryRead,             0x80,   "A_UserMemory_Read";
        UserMemoryResponse,         0x81,   "A_UserMemory_Response";
        UserMemoryWrite,            0x82,   "A_UserMemory_Write";
        UserMemoryBitWrite,         0x84,   "A_UserMemoryBit_Write";

        UserManufacturerInfoRead,   0x85,   "A_UserManufacturerInfo_Read";
        UserManufacturerInfoResponse, 0x86, "A_UserManufacturerInfo_Response";
        FunctionPropertyCommand,    0x87,   "A_FunctionPropertyCommand";
        FunctionPropertyStateRead,  0x88,   "A_FunctionPropertyState_Read";
        FunctionPropertyStateResponse, 0x89, "A_FunctionPropertyState_Response";

        // Legacy coupler services (03/03/07 §3.6). These are escaped APCIs;
        // published coupler profiles still use them even though new profiles
        // are directed toward Interface Object services.
        FilterTableOpen,            0xc0,   "A_FilterTable_Open";
        FilterTableRead,            0xc1,   "A_FilterTable_Read";
        FilterTableResponse,        0xc2,   "A_FilterTable_Response";
        FilterTableWrite,           0xc3,   "A_FilterTable_Write";
        RouterMemoryRead,           0xc8,   "A_RouterMemory_Read";
        RouterMemoryResponse,       0xc9,   "A_RouterMemory_Response";
        RouterMemoryWrite,          0xca,   "A_RouterMemory_Write";

        MemoryBitWrite,             0xd0,   "A_MemoryBit_Write";
        AuthorizeRequest,           0xd1,   "A_Authorize_Request";
        AuthorizeResponse,          0xd2,   "A_Authorize_Response";
        KeyWrite,                   0xd3,   "A_Key_Write";
        KeyResponse,                0xd4,   "A_Key_Response";
        PropertyValueRead,          0xd5,   "A_PropertyValue_Read";
        PropertyValueResponse,      0xd6,   "A_PropertyValue_Response";
        PropertyValueWrite,         0xd7,   "A_PropertyValue_Write";
        PropertyDescriptionRead,    0xd8,   "A_PropertyDescription_Read";
        PropertyDescriptionResponse, 0xd9,  "A_PropertyDescription_Response";

        NetworkParameterRead,                   0xda,   "A_NetworkParameter_Read";
        NetworkParameterInfoReport,             0xdb,   "A_NetworkParameter_InfoReport";

        IndividualAddressSerialNumberRead,      0xdc,   "A_IndividualAddressSerialNumber_Read";
        IndividualAddressSerialNumberResponse,  0xdd,   "A_IndividualAddressSerialNumber_Response";
        IndividualAddressSerialNumberWrite,     0xde,   "A_IndividualAddressSerialNumber_Write";

        DomainAddressWrite,                     0xe0,   "A_DomainAddress_Write";
        DomainAddressRead,                      0xe1,   "A_DomainAddress_Read";
        DomainAddressResponse,                  0xe2,   "A_DomainAddress_Response";

        DomainAddressSelectiveRead,             0xe3,   "A_DomainAddressSelective_Read";

        NetworkParameterWrite,                  0xe4,   "A_NetworkParameter_Write";

        LinkRead,                               0xe5,   "A_Link_Read";
        LinkResponse,                           0xe6,   "A_Link_Response";
        LinkWrite,                              0xe7,   "A_Link_Write";

        DomainAddressSerialNumberRead,          0xec,   "A_DomainAddressSerialNumber_Read";
        DomainAddressSerialNumberResponse,      0xed,   "A_DomainAddressSerialNumber_Response";
        DomainAddressSerialNumberWrite,         0xee,   "A_DomainAddressSerialNumber_Write";

        SecureService,                          0xf1,   "A_Secure_Service";

        Empty,                      0,      "<Empty>";
        _,                                  "Unknown APCI code 0x{:x}";
    }
);

/// Decode an [`ApciCode`] from a raw internal-format message buffer.
///
/// This is the standalone equivalent of [`KnxMessageBuffer::get_apci_code`],
/// usable without constructing a full message buffer. The buffer must start at
/// offset 0 of the internal format (ctrl byte) and contain at least
/// `MSG_APCI + 2` bytes.
pub fn decode_apci_code(buf: &[u8]) -> Option<ApciCode> {
    use offsets::MSG_APCI;

    if buf.len() < MSG_APCI + 2 {
        return None;
    }

    let apci_u16 = u16::from_be_bytes([buf[MSG_APCI], buf[MSG_APCI + 1]]);
    Some(ApciCode::from_wire10(apci_u16 & 0x03FF))
}

impl ApciCode {
    /// Decode from the 10-bit APCI wire word (octet 6 bits 1..0 and
    /// octet 7 of a TP1 standard frame, 03/03/07 §3.1).
    ///
    /// Short services carry their payload in the low 6 bits of the
    /// word, so those bits are ignored here and stay available to the
    /// caller; the user, escape and extended-property families spend
    /// them on the service code instead.
    pub fn from_wire10(apci10: u16) -> Self {
        let apci_raw = ((apci10 & 0x03C0) >> 6) as u8;
        let low_byte = (apci10 & 0xFF) as u8;

        if apci_raw == Self::UserMessage.into() {
            Self::from(low_byte & 0xbf)
        } else if apci_raw == Self::Escape.into() {
            Self::from(low_byte)
        } else if apci_raw == 7 && ((low_byte & 0x3f) > 7) {
            Self::from(low_byte & 0x7f)
        } else {
            Self::from(apci_raw)
        }
    }

    /// The 10-bit APCI wire word for this code, before any payload.
    ///
    /// Short services leave their low 6 bits zero for the caller to OR
    /// a `small6` payload into; the other families return the complete
    /// word. The internal coding stores the wire family in the top two
    /// bits of the code (see the enum's doc comment), which is what
    /// makes this a four-way match.
    ///
    /// [`UserMessage`](Self::UserMessage) and [`Escape`](Self::Escape)
    /// are family markers rather than services and do not round-trip
    /// through [`from_wire10`](Self::from_wire10).
    pub fn wire10_base(self) -> u16 {
        let code: u8 = self.into();
        match code >> 6 {
            // Short codes: the code is bits 9..6, payload below.
            0 => u16::from(code) << 6,
            // Extended property services: apci_raw = 7, code in the
            // low 7 bits of the second octet.
            1 => 0x1C0 | u16::from(code),
            // User services: apci_raw = UserMessage, code in the low
            // 6 bits of the second octet.
            2 => 0x2C0 | u16::from(code & 0x3F),
            // Escaped services: apci_raw = Escape, code is the whole
            // second octet.
            _ => 0x300 | u16::from(code),
        }
    }
}

create_protocol_enum!(
    /// Address types
    #[derive(Eq, PartialEq, Copy, Clone)]
    pub enum AddressType: u8 {
        Individual,                 0,      "Individual address";
        Broadcast,                  0x90,   "Broadcast address";
        SystemBroadcast,            0x91,   "System broadcast address";
        Group,                      0x80,   "Group address";
        _,                                  "Unknown address type 0x{:x}";
    }
);

create_protocol_enum!(
    /// Hop count types
    #[derive(Eq, PartialEq, Copy, Clone)]
    pub enum HopCountType: u8 {
        Unlimited,                  7,      "Hop count = 7 (unlimited)";
        Default,                    0,      "Default hop count as set by network layer";
        _,                                  "Unknown address type 0x{:x}";
    }
);

create_protocol_enum!(
    /// Frame types
    #[derive(Eq, PartialEq, Copy, Clone)]
    pub enum FrameType: bool {
        Standard, true, "Standard";
        Extended, false, "Extended";
    }
);

create_protocol_enum!(
    /// Frame repition flag values
    #[derive(Eq, PartialEq, Copy, Clone)]
    pub enum Repetition: bool {
        WasNotRepeated, true, "not repeated";
        WasRepeated, false, "repeated";

        AllowRepetition, true, "Allow repetitions";
        DoNotRepeat, false, "Do not repeat";
    }
);

create_protocol_enum!(
    /// System broadcast flag values
    #[derive(Eq, PartialEq, Copy, Clone)]
    pub enum SystemBroadcast: bool {
        NoSysBroadcast, true, "No System Broadcast";
        SysBroadcast, false, "System Broadcast";
    }
);

create_protocol_enum!(
    /// ACK type flag values
    #[derive(Eq, PartialEq, Copy, Clone)]
    pub enum AckType: bool {
        AckRequested, true, "ACK requested";
        AckDontCare, false, "ACK don't care";
    }
);

create_protocol_enum!(
    /// Confirmation flag values
    #[derive(Eq, PartialEq, Copy, Clone)]
    pub enum Confirm: bool {
        Err, true, "Error";
        NoError, false, "No error";
    }
);

/// CTRL2 in an extended wire frame or a canonical internal message (`A HHH EEEE`).
///
/// Standard TP1 wire frames carry a length nibble instead of EFF; normalize
/// those frames before interpreting that nibble through this type.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct Ctrl2Field(u8);

impl Ctrl2Field {
    const GROUP_MASK: u8 = 0x80;
    const HOP_MASK: u8 = 0x70;
    const HOP_SHIFT: u8 = 4;
    const EFF_MASK: u8 = 0x0F;

    pub fn new(value: u8) -> Self {
        Self(value)
    }

    /// The A bit, including broadcast destinations which use group addressing.
    pub fn is_group_addressed(&self) -> bool {
        self.0 & Self::GROUP_MASK != 0
    }

    pub fn hop_count(&self) -> u8 {
        (self.0 & Self::HOP_MASK) >> Self::HOP_SHIFT
    }

    pub fn extended_frame_format(&self) -> u8 {
        self.0 & Self::EFF_MASK
    }

    /// CCM authenticates `A000EEEE`; couplers may change the hop count.
    pub fn ccm_at(&self) -> u8 {
        self.0 & !Self::HOP_MASK
    }

    pub fn set_group_addressed(&mut self, group: bool) {
        self.0 = (self.0 & !Self::GROUP_MASK) | if group { Self::GROUP_MASK } else { 0 };
    }

    /// Set the three-bit hop count, preserving address type and EFF.
    pub fn set_hop_count(&mut self, count: u8) {
        self.0 = (self.0 & !Self::HOP_MASK) | ((count << Self::HOP_SHIFT) & Self::HOP_MASK);
    }
}

impl From<u8> for Ctrl2Field {
    fn from(value: u8) -> Self {
        Self(value)
    }
}

impl From<Ctrl2Field> for u8 {
    fn from(field: Ctrl2Field) -> Self {
        field.0
    }
}

/// A KNX message CTRL1 field
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct Ctrl1Field(u8);

impl Ctrl1Field {
    const FT_FLAG_MASK: u8 = 0b10000000;
    const R_FLAG_MASK: u8 = 0b00100000;
    const SB_FLAG_MASK: u8 = 0b00010000;
    const A_FLAG_MASK: u8 = 0b00000010;
    const C_FLAG_MASK: u8 = 0b00000001;

    const P_SHIFT: u8 = 2;
    const P_LEN: u8 = 2;
    const P_MAX: u8 = (1 << Self::P_LEN) - 1;
    const P_MASK: u8 = Self::P_MAX << Self::P_SHIFT;

    pub fn new(flags: u8) -> Self {
        Self(flags)
    }

    fn get_flag(&self, mask: u8) -> bool {
        self.0 & mask > 0
    }

    fn set_flag(&mut self, mask: u8, set: bool) {
        let v = self.0;
        self.0 = if set { v | mask } else { v & !mask };
    }

    pub fn ft(&self) -> FrameType {
        self.get_flag(Self::FT_FLAG_MASK).try_into().unwrap()
    }

    pub fn set_ft<FT: Into<bool>>(&mut self, ft: FT) {
        self.set_flag(Self::FT_FLAG_MASK, ft.into());
    }

    pub fn r(&self) -> Repetition {
        self.get_flag(Self::R_FLAG_MASK).try_into().unwrap()
    }

    pub fn set_r<R: Into<bool>>(&mut self, r: R) {
        self.set_flag(Self::R_FLAG_MASK, r.into());
    }

    pub fn sb(&self) -> SystemBroadcast {
        self.get_flag(Self::SB_FLAG_MASK).try_into().unwrap()
    }

    pub fn set_sb<SB: Into<bool>>(&mut self, sb: SB) {
        self.set_flag(Self::SB_FLAG_MASK, sb.into());
    }

    pub fn priority(&self) -> Priority {
        ((self.0 & Self::P_MASK) >> Self::P_SHIFT).into()
    }

    pub fn set_priority<P: Into<u8>>(&mut self, priority: P) {
        let priority: u8 = priority.into();
        debug_assert!(priority <= Self::P_MAX);
        let v = self.0;
        self.0 = (v & !Self::P_MASK) | (priority) << Self::P_SHIFT;
    }

    /// Get the acknowledge request flag.
    /// Note: This field is only meaningful for L_Data.req messages.
    pub fn a(&self) -> AckType {
        self.get_flag(Self::A_FLAG_MASK).try_into().unwrap()
    }

    /// Set the acknowledge request flag.
    /// Note: This field is only meaningful for L_Data.req messages.
    pub fn set_a<A: Into<bool>>(&mut self, a: A) {
        self.set_flag(Self::A_FLAG_MASK, a.into());
    }

    /// Get the confirmation flag.
    /// Note: This field is only meaningful for L_Data.con messages.
    pub fn c(&self) -> Confirm {
        self.get_flag(Self::C_FLAG_MASK).try_into().unwrap()
    }

    pub fn set_c(&mut self, c: Confirm) {
        self.set_flag(Self::C_FLAG_MASK, c.into());
    }
}

impl From<u8> for Ctrl1Field {
    fn from(value: u8) -> Self {
        Ctrl1Field(value)
    }
}

impl From<Ctrl1Field> for u8 {
    fn from(value: Ctrl1Field) -> Self {
        value.0
    }
}

create_protocol_enum!(
    /// TPCI Data or Control packet flag
    #[derive(Eq, PartialEq, Copy, Clone)]
    pub enum DataControl: bool {
        Control, true, "Control";
        Data, false, "Data";
    }
);

create_protocol_enum!(
    /// TPCI Numbered or unnumbered packet flag
    #[derive(Eq, PartialEq, Copy, Clone)]
    pub enum Numbered: bool {
        Numbered, true, "Numbered";
        Unnumbered, false, "Unnumbered";
    }
);

create_protocol_enum!(
    /// TPCI Control Type
    #[derive(Eq, PartialEq, Copy, Clone)]
    pub enum ControlType: u8 {
        Connect,    0,  "Connect";
        Disconnect, 1,  "Disconnect";
        ACK,        2,  "ACK";
        NACK,       3,  "NACK";
        _,              "Unknown control type 0x{:x}";
    }
);

impl Tpci {
    /// The TPCI octet for this PDU (03/03/04 §2.3, TPCI coding).
    ///
    /// Data variants return only the TPCI bits — for a data TPDU the
    /// low two bits of the octet belong to the APCI, so the caller ORs
    /// the APCI word on top. Control variants return the complete
    /// octet.
    pub fn octet(self) -> u8 {
        match self {
            Tpci::DataBroadcast | Tpci::DataSystemBroadcast | Tpci::DataGroup | Tpci::DataIndividual => 0x00,
            Tpci::DataConnected(seq) => 0x40 | ((seq & 0x0F) << 2),
            Tpci::Connect => 0x80,
            Tpci::Disconnect => 0x81,
            Tpci::Ack(seq) => 0xC2 | ((seq & 0x0F) << 2),
            Tpci::Nack(seq) => 0xC3 | ((seq & 0x0F) << 2),
        }
    }

    /// Decode a raw TPCI octet (03/03/04 §2.3).
    ///
    /// All unnumbered-data variants share the on-wire octet 00h — the
    /// distinction lives in the frame's destination address, so the
    /// address type must be supplied. Data octets have their low two
    /// bits ignored (they are APCI); control octets are matched
    /// exactly. Returns `None` for the combinations the spec leaves
    /// reserved: unnumbered data with any of bits 5..2 set, unnumbered
    /// control other than `T_Connect`/`T_Disconnect`, and numbered
    /// control other than `T_ACK`/`T_NAK`.
    pub fn from_octet(octet: u8, addr_type: AddressType) -> Option<Tpci> {
        let field = TpciField::new(octet);
        match (field.dc(), field.n()) {
            (DataControl::Data, Numbered::Unnumbered) => {
                // Bits 5..2 are reserved in an unnumbered data TPCI.
                if field.seqno() != 0 {
                    return None;
                }
                match addr_type {
                    AddressType::Broadcast => Some(Tpci::DataBroadcast),
                    AddressType::SystemBroadcast => Some(Tpci::DataSystemBroadcast),
                    AddressType::Group => Some(Tpci::DataGroup),
                    AddressType::Individual => Some(Tpci::DataIndividual),
                    AddressType::Other(_) => None,
                }
            }
            (DataControl::Data, Numbered::Numbered) => Some(Tpci::DataConnected(field.seqno())),
            (DataControl::Control, Numbered::Unnumbered) => match (field.seqno(), field.ctrl_type()) {
                (0, ControlType::Connect) => Some(Tpci::Connect),
                (0, ControlType::Disconnect) => Some(Tpci::Disconnect),
                _ => None,
            },
            (DataControl::Control, Numbered::Numbered) => match field.ctrl_type() {
                ControlType::ACK => Some(Tpci::Ack(field.seqno())),
                ControlType::NACK => Some(Tpci::Nack(field.seqno())),
                _ => None,
            },
        }
    }
}

/// A KNX message TPCI field
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct TpciField(u8);

impl TpciField {
    const DC_FLAG_MASK: u8 = 0b10000000;
    const N_FLAG_MASK: u8 = 0b01000000;

    const SEQNO_SHIFT: u8 = 2;
    const SEQNO_LEN: u8 = 4;
    const SEQNO_MAX: u8 = (1 << Self::SEQNO_LEN) - 1;
    const SEQNO_MASK: u8 = Self::SEQNO_MAX << Self::SEQNO_SHIFT;

    const CTRLT_SHIFT: u8 = 0;
    const CTRLT_LEN: u8 = 2;
    const CTRLT_MAX: u8 = (1 << Self::CTRLT_LEN) - 1;
    const CTRLT_MASK: u8 = Self::CTRLT_MAX << Self::CTRLT_SHIFT;

    pub fn new(flags: u8) -> Self {
        Self(flags)
    }

    fn get_flag(&self, mask: u8) -> bool {
        self.0 & mask > 0
    }

    fn set_flag(&mut self, mask: u8, set: bool) {
        let v = self.0;
        self.0 = if set { v | mask } else { v & !mask };
    }

    pub fn dc(&self) -> DataControl {
        self.get_flag(Self::DC_FLAG_MASK).try_into().unwrap()
    }

    pub fn set_dc<DC: Into<bool>>(&mut self, dc: DC) {
        self.set_flag(Self::DC_FLAG_MASK, dc.into());
    }

    pub fn n(&self) -> Numbered {
        self.get_flag(Self::N_FLAG_MASK).try_into().unwrap()
    }

    pub fn set_n<N: Into<bool>>(&mut self, n: N) {
        self.set_flag(Self::N_FLAG_MASK, n.into());
    }

    pub fn seqno(&self) -> u8 {
        (self.0 & Self::SEQNO_MASK) >> Self::SEQNO_SHIFT
    }

    pub fn set_seqno<S: Into<u8>>(&mut self, seqno: S) {
        let seqno: u8 = seqno.into();
        debug_assert!(seqno <= Self::SEQNO_MAX);
        let v = self.0;
        self.0 = (v & !Self::SEQNO_MASK) | (seqno) << Self::SEQNO_SHIFT;
    }

    pub fn ctrl_type(&self) -> ControlType {
        ((self.0 & Self::CTRLT_MASK) >> Self::CTRLT_SHIFT).into()
    }

    pub fn set_ctrl_type<C: Into<u8>>(&mut self, ctrl_type: C) {
        let ctrl_type: u8 = ctrl_type.into();
        debug_assert!(ctrl_type <= Self::CTRLT_MAX);
        let v = self.0;
        self.0 = (v & !Self::CTRLT_MASK) | (ctrl_type) << Self::CTRLT_SHIFT;
    }
}

// ============================================================================
// Message Format Markers
// ============================================================================

/// Marker trait for message format types.
///
/// This trait is sealed and cannot be implemented outside this crate.
pub trait MessageFormat: private::Sealed {}

mod private {
    pub trait Sealed {}
    impl Sealed for super::InternalFormat {}
    impl Sealed for super::CemiFormat {}
    impl Sealed for super::Tp1Format {}
}

/// Internal KNX message format used within the stack.
///
/// This is the canonical format used after link layer processing.
/// Messages in this format can be parsed and modified using `KnxMessageBuffer` methods.
///
/// Layout:
/// ```text
/// +--------+---------+---------+--------+---------+--------------------+
/// | CTRL   | SRC     | DEST    | AT/HC/ | TPCI    | DATA               |
/// | Field  | Address | Address | EFF    | /APCI   | (variable length)  |
/// +--------+---------+---------+--------+---------+--------------------+
/// | 1 byte | 2 bytes | 2 bytes | 1 byte | 1 byte  | 0..(buffer_size-7) |
/// +--------+---------+---------+--------+---------+--------------------+
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InternalFormat;
impl MessageFormat for InternalFormat {}

/// cEMI (Common External Message Interface) format.
///
/// Used by KNX/IP and USB link layers. This format has additional header bytes
/// compared to the internal format:
/// - Message code (1 byte)
/// - Additional info length (1 byte)
/// - Additional info (variable, usually 0)
/// - Control field 2 (1 byte) - contains AT/HC that's in NPDU for internal format
///
/// Converting from cEMI to Internal removes 3+ bytes from the front.
/// Converting from Internal to cEMI requires 3 bytes of headroom.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CemiFormat;
impl MessageFormat for CemiFormat {}

/// TP1 wire format as used on the twisted pair bus.
///
/// Similar to internal format but includes:
/// - Length field embedded in NPDU (for standard frames)
/// - Extended control field (for extended frames)
/// - Checksum byte at the end
///
/// Used by TPUART link layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tp1Format;
impl MessageFormat for Tp1Format {}

// ============================================================================
// KnxMessageBuffer
// ============================================================================

/// Required security level for an outbound message, carried out-of-band
/// alongside the wire bytes so the Secure Application Layer can apply the
/// correct §5.5.3.x decision tree without inspecting the buffer's contents
/// or duplicating policy lookups.
///
/// Producers stamp this on each outbound buffer; the S-AL reads it during
/// outbox drain. Insecure stacks have no S-AL and the field is ignored.
///
/// Spec mapping (03/05/01 §6.3.15.3 Table 108):
///
/// - `Plain`     → `par_auth = 0`, `par_conf = 0`
/// - `Auth`      → `par_auth = 1`, `par_conf = 0`
/// - `AuthConf`  → `par_auth = 1`, `par_conf = 1`
///
/// `Unspecified` is the implicit default. The Secure Application Layer
/// stamps incoming secure indications with the matching `Auth`/`AuthConf`
/// level; `MessageBuilder::respond_to` propagates that stamp onto the
/// response buffer; `try_encrypt_outgoing` reads it at outbox drain.
/// Plain incoming flows leave the indication at `Unspecified`, the
/// response inherits `Unspecified`, and the drain emits plaintext —
/// no side-channel context required. Insecure stacks never set this
/// to anything other than `Unspecified` and the field is effectively
/// inert.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Default)]
pub enum RequiredSecurity {
    /// Default: emit plaintext. Reactive responses to plain incoming
    /// frames inherit this via `respond_to`; non-secure devices use
    /// it for everything.
    #[default]
    Unspecified,
    /// Send plaintext explicitly (e.g. spontaneous broadcasts that are plain
    /// by spec, like `A_NetworkParameter_InfoReport` security reports per
    /// 03/05/01 §6.3.11.4).
    Plain,
    /// Authenticate (MAC over plaintext payload).
    Auth,
    /// Authenticate and encrypt.
    AuthConf,
}

/// A KNX message buffer with compile-time format tracking.
///
/// The format parameter `F` indicates what wire format the message data is in:
///
/// - [`InternalFormat`]: The canonical format used within the stack (default)
/// - [`CemiFormat`]: cEMI format used by KNX/IP and USB
/// - [`Tp1Format`]: TP1 wire format used on the bus
///
/// Format-specific methods are only available when the buffer is in the correct format.
/// Use conversion methods like `into_internal()` or `into_cemi()` to change formats.
///
/// # Internal format
///
/// The canonical format resembles a TP1 standard frame, but omits the length
/// octet and puts the extended-frame-format bit into the address-type/hop-count
/// field. The buffer tracks its used length.
///
/// ```text
/// +--------+---------+---------+--------+---------+--------------------+
/// | CTRL   | SRC     | DEST    | AT/HC/ | TPCI    | DATA               |
/// | Field  | Address | Address | EFF    | /APCI   | (variable length)  |
/// +--------+---------+---------+--------+---------+--------------------+
/// | 1 byte | 2 bytes | 2 bytes | 1 byte | 1 byte  | 0..(buffer_size-7) |
/// +--------+---------+---------+--------+---------+--------------------+
///
/// CTRL byte:
///   7   6   5   4   3   2   1   0
/// +---+---+---+---+---+---+---+---+
/// |FT | - | R | SB| PR| PR| A | C |
/// +---+---+---+---+---+---+---+---+
/// ```
///
/// `FT` is the frame type, `R` the repeat flag, `SB` system broadcast,
/// `PR` priority, `A` the L_Data.req acknowledgement flag, and `C` the
/// L_Data.con confirmation flag.
///
/// # Example
///
/// ```ignore
/// // Receive cEMI from KNX/IP
/// let cemi_msg = KnxMessageBuffer::<_, CemiFormat>::from_cemi(buffer);
///
/// // Convert to internal format for stack processing; a malformed frame is
/// // rejected instead of being relabelled as internal format
/// let internal_msg = cemi_msg.try_into_internal()?;
///
/// // Now we can use internal format methods
/// let apci = internal_msg.get_apci_code();
/// ```
pub struct KnxMessageBuffer<B: Deref<Target = [u8]>, F: MessageFormat = InternalFormat> {
    service_type: ServiceType,
    buf: B,
    /// Where to look up the access level for this message.
    /// Set by the transport layer (or link layer for special paths like
    /// KNX/IP Device Management).
    access_source: AccessSource,
    /// TL outgoing sequence number for connection-oriented messages.
    ///
    /// Set by the TL on incoming `T_Data_Ind` to tell the S-AL what
    /// sequence number the TL will use when sending the response on
    /// this connection. The S-AL needs this to include the correct
    /// TPCI bits in the CCM B0 block before encrypting.
    outgoing_tl_seq: Option<u8>,
    /// Required security level for outbound messages. Producers (AL,
    /// S-AL spontaneous helpers) stamp this so the S-AL outbox drain
    /// can apply the §5.5.3.x decision tree uniformly across group,
    /// P2P, broadcast, and tool-access paths. See [`RequiredSecurity`].
    required_security: RequiredSecurity,
    /// Whether the outbound frame must use the tool key (SCF bit 7).
    ///
    /// Orthogonal to [`required_security`] — that field selects auth
    /// vs. auth+conf, this flag selects which key table to consult.
    /// On reactive responses to tool-access requests, the S-AL stamps
    /// this on the indication and `MessageBuilder::respond_to`
    /// propagates it to the response, so drain-time encryption picks
    /// the live tool key. Default `false` for non-secure paths.
    tool_access_required: bool,
    /// Marker for the message format
    _format: PhantomData<F>,
}

impl<B: Deref<Target = [u8]>, F: MessageFormat> core::fmt::Debug for KnxMessageBuffer<B, F> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "KnxMessage {{ {:?}: {:x?} }}", self.service_type, self.buf.as_ref())
    }
}

#[cfg(feature = "defmt")]
impl<B: Deref<Target = [u8]>, F: MessageFormat> defmt::Format for KnxMessageBuffer<B, F> {
    fn format(&self, f: defmt::Formatter) {
        defmt::write!(f, "KnxMessage {{ {}: {:02x} }}", self.service_type, self.buf.as_ref())
    }
}

// ============================================================================
// Methods available for any format
// ============================================================================

impl<B: Deref<Target = [u8]>, F: MessageFormat> KnxMessageBuffer<B, F> {
    /// Consume the message and return the inner buffer.
    pub fn into_inner(self) -> B {
        self.buf
    }

    /// Consume the message and return both the buffer and service type.
    ///
    /// This is useful when you need to transform a message while preserving
    /// its service type (e.g., for confirmations).
    pub fn into_parts(self) -> (B, ServiceType) {
        (self.buf, self.service_type)
    }

    pub fn buf(&self) -> &B {
        &self.buf
    }

    pub fn service_type(&self) -> ServiceType {
        self.service_type
    }

    pub fn set_service_type(&mut self, service_type: ServiceType) {
        self.service_type = service_type;
    }

    /// Get the access source for this message.
    pub fn access_source(&self) -> AccessSource {
        self.access_source
    }

    /// Set the access source for this message.
    pub fn set_access_source(&mut self, source: AccessSource) {
        self.access_source = source;
    }

    /// Get the TL outgoing sequence number hint for this message.
    pub fn outgoing_tl_seq(&self) -> Option<u8> {
        self.outgoing_tl_seq
    }

    /// Set the TL outgoing sequence number hint.
    pub fn set_outgoing_tl_seq(&mut self, seq: u8) {
        self.outgoing_tl_seq = Some(seq);
    }

    /// Get the required security level annotated on this message.
    ///
    /// Producers stamp this on outbound buffers; the Secure Application
    /// Layer reads it during outbox drain to decide whether to encrypt.
    pub fn required_security(&self) -> RequiredSecurity {
        self.required_security
    }

    /// Set the required security level for this outbound message.
    ///
    /// Most call sites should use `MessageBuilder::with_required_security`
    /// at construction time instead of mutating the buffer post-build.
    pub fn set_required_security(&mut self, level: RequiredSecurity) {
        self.required_security = level;
    }

    /// Whether this message must be encrypted with the tool key.
    pub fn tool_access_required(&self) -> bool {
        self.tool_access_required
    }

    /// Set the tool-access flag for this outbound message.
    ///
    /// Most call sites should use `MessageBuilder::with_tool_access`
    /// at construction time instead of mutating the buffer post-build.
    pub fn set_tool_access_required(&mut self, tool_access: bool) {
        self.tool_access_required = tool_access;
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.len() == 0
    }
}

// ============================================================================
// Constructors and methods for InternalFormat (the default)
// ============================================================================

impl<B: Deref<Target = [u8]>> KnxMessageBuffer<B, InternalFormat> {
    /// Create a new KnxMessageBuffer in internal format.
    pub fn new(buf: B, service_type: ServiceType) -> Self {
        KnxMessageBuffer {
            service_type,
            buf,
            access_source: AccessSource::Default,
            outgoing_tl_seq: None,
            required_security: RequiredSecurity::Unspecified,
            tool_access_required: false,
            _format: PhantomData,
        }
    }

    /// Create a KnxMessageBuffer from a buffer, using a default service type.
    ///
    /// This is useful when reconstructing a message from a raw buffer where
    /// the service type will be set separately.
    pub fn from_buffer(buf: B) -> Self {
        KnxMessageBuffer {
            service_type: ServiceType::L_Data_Ind,
            buf,
            access_source: AccessSource::Default,
            outgoing_tl_seq: None,
            required_security: RequiredSecurity::Unspecified,
            tool_access_required: false,
            _format: PhantomData,
        }
    }

    /// Helper function to get an integer from a byte array
    fn read_u16_be(&self, pos: usize) -> u16 {
        u16::from_be_bytes([self.buf[pos], self.buf[pos + 1]])
    }

    pub fn ctrl_field(&self) -> &Ctrl1Field {
        use offsets::*;
        unsafe { &*(&self.buf[MSG_CONTROL] as *const u8 as *const Ctrl1Field) }
    }

    pub fn tpci_field(&self) -> &TpciField {
        use offsets::*;
        unsafe { &*(&self.buf[MSG_TPCI] as *const u8 as *const TpciField) }
    }

    pub fn ctrl2_field(&self) -> Ctrl2Field {
        Ctrl2Field::new(self.buf[offsets::MSG_ADDR_TYPE])
    }

    /// Get the APCI value from the message as an enum.
    ///
    /// Returns `ApciCode::Empty` for messages shorter than
    /// `MSG_APCI + 2` (pure transport-control frames like
    /// `T_Connect` / `T_Disconnect` / `T_ACK` that legitimately
    /// carry no APDU). Callers that only care about specific
    /// APCI codes (e.g. `SecureService`) will see `Empty` for
    /// these frames and forward them unchanged; callers that
    /// assumed the message had an APDU were already buggy and
    /// the old panic merely deferred the crash.
    ///
    /// See also [`decode_apci_code`] for a standalone version
    /// that works on raw `&[u8]` slices.
    pub fn get_apci_code(&self) -> ApciCode {
        decode_apci_code(&self.buf).unwrap_or(ApciCode::Empty)
    }

    /// Get the 6-bit data field from a short APCI message.
    ///
    /// For short APCI codes (GroupValueRead, GroupValueResponse, GroupValueWrite, etc.),
    /// the lower 6 bits of the second APCI byte contain a small data payload.
    /// This is commonly used for:
    /// - GroupValueRead: Should always be 0x00 for a valid read request
    /// - GroupValueResponse/Write with 1-bit data: Contains the 1-bit value in bit 0
    ///
    /// # Returns
    /// The 6-bit data value (0x00-0x3F)
    pub fn get_short_apci_data(&self) -> u8 {
        use offsets::*;
        self.buf[MSG_APCI + 1] & 0x3F
    }

    /// Get the source address from the message
    pub fn get_source_addr(&self) -> IndividualAddress {
        use offsets::*;
        IndividualAddress::from_bytes(&self.buf[MSG_SOURCE_ADDR..MSG_SOURCE_ADDR + 2])
    }

    /// Get the destination address from the message
    pub fn get_dest_addr(&self) -> DestinationAddress {
        use offsets::*;

        let group_addressed = self.ctrl2_field().is_group_addressed();

        if group_addressed && self.read_u16_be(MSG_DEST_ADDR) == 0 {
            if self.ctrl_field().sb() == SystemBroadcast::SysBroadcast {
                DestinationAddress::SystemBroadcast
            } else {
                DestinationAddress::Broadcast
            }
        } else if group_addressed {
            DestinationAddress::Group(GroupAddress::from_bytes(&self.buf[MSG_DEST_ADDR..MSG_DEST_ADDR + 2]))
        } else {
            DestinationAddress::Individual(IndividualAddress::from_bytes(&self.buf[MSG_DEST_ADDR..MSG_DEST_ADDR + 2]))
        }
    }

    /// Get the connection nr from the message
    ///
    /// This is stored instead of the destination address in the message and
    /// is replaced by the transport layer with the real group address through
    /// the grouap address table (ADT).
    pub fn get_connection_nr(&self) -> u16 {
        use offsets::*;
        self.read_u16_be(MSG_DEST_ADDR)
    }

    /// Get the address type from the message as an enum based on the address type and system broadcast flags
    pub fn get_address_type(&self) -> AddressType {
        use offsets::*;

        let group_addressed = self.ctrl2_field().is_group_addressed();

        if group_addressed && self.read_u16_be(MSG_DEST_ADDR) == 0 {
            if self.ctrl_field().sb() == SystemBroadcast::SysBroadcast {
                AddressType::SystemBroadcast
            } else {
                AddressType::Broadcast
            }
        } else if group_addressed {
            AddressType::Group
        } else {
            AddressType::Individual
        }
    }

    /// Get the TPCI from the message as an enum.
    ///
    /// Note: This method uses the address type to determine the TPCI variant,
    /// even though address type is conceptually part of the network layer.
    /// This is a practical trade-off for message parsing convenience.
    pub fn get_tpci(&self) -> Option<Tpci> {
        let addr_type = self.get_address_type();
        let control = self.tpci_field().dc();
        let numbered = self.tpci_field().n();
        let seqno = self.tpci_field().seqno();
        let ctrl_type = self.tpci_field().ctrl_type();

        match (addr_type, control, numbered, seqno, ctrl_type) {
            (AddressType::Broadcast, DataControl::Data, Numbered::Unnumbered, 0, _) => Some(Tpci::DataBroadcast),
            (AddressType::SystemBroadcast, DataControl::Data, Numbered::Unnumbered, 0, _) => {
                Some(Tpci::DataSystemBroadcast)
            }

            (AddressType::Group, DataControl::Data, Numbered::Unnumbered, 0, _) => Some(Tpci::DataGroup),
            (AddressType::Individual, DataControl::Data, Numbered::Unnumbered, 0, _) => Some(Tpci::DataIndividual),
            (AddressType::Individual, DataControl::Data, Numbered::Numbered, _, _) => Some(Tpci::DataConnected(seqno)),
            (AddressType::Individual, DataControl::Control, Numbered::Unnumbered, 0, ControlType::Connect) => {
                Some(Tpci::Connect)
            }
            (AddressType::Individual, DataControl::Control, Numbered::Unnumbered, 0, ControlType::Disconnect) => {
                Some(Tpci::Disconnect)
            }
            (AddressType::Individual, DataControl::Control, Numbered::Numbered, _, ControlType::ACK) => {
                Some(Tpci::Ack(seqno))
            }
            (AddressType::Individual, DataControl::Control, Numbered::Numbered, _, ControlType::NACK) => {
                Some(Tpci::Nack(seqno))
            }
            _ => None,
        }
    }

    /// Get the hop count from the message
    pub fn get_hop_count(&self) -> u8 {
        self.ctrl2_field().hop_count()
    }

    /// Get the hop count type from the message as a HopCountType enum
    pub fn get_hop_count_type(&self) -> HopCountType {
        HopCountType::from(self.get_hop_count())
    }
}

// ============================================================================
// Mutable methods for any format
// ============================================================================

impl<B: DerefMut<Target = [u8]>, F: MessageFormat> KnxMessageBuffer<B, F> {
    pub fn buf_mut(&mut self) -> &mut B {
        &mut self.buf
    }
}

// ============================================================================
// Mutable methods for InternalFormat
// ============================================================================

impl<B: DerefMut<Target = [u8]>> KnxMessageBuffer<B, InternalFormat> {
    /// Helper function to set an integer in a byte array
    fn write_u16_be(&mut self, pos: usize, value: u16) {
        let bytes = value.to_be_bytes();
        self.buf[pos] = bytes[0];
        self.buf[pos + 1] = bytes[1];
    }

    /// Get a mutable reference to the CTRL1 field
    pub fn ctrl_field_mut(&mut self) -> &mut Ctrl1Field {
        use offsets::*;
        unsafe { &mut *(&mut self.buf[MSG_CONTROL] as *const u8 as *mut Ctrl1Field) }
    }

    /// Get a mutable reference to the TPCI field
    pub fn tpci_field_mut(&mut self) -> &mut TpciField {
        use offsets::*;
        unsafe { &mut *(&mut self.buf[MSG_TPCI] as *const u8 as *mut TpciField) }
    }

    /// Set the APCI value in the message from an enum
    pub fn set_apci_code(&mut self, apci: ApciCode) {
        use offsets::*;

        let apci_value: u8 = apci.into();
        let category = apci_value & 0xc0;

        match category {
            // Extended
            0x40 => {
                self.buf[MSG_APCI] = (self.buf[MSG_APCI] & 0xfc) | 1;
                self.buf[MSG_APCI + 1] = apci_value | 0xc0;
            }
            // User
            0x80 => {
                self.buf[MSG_APCI] = (self.buf[MSG_APCI] & 0xfc) | 2;
                self.buf[MSG_APCI + 1] = apci_value | 0xc0;
            }
            // Escaped
            0xc0 => {
                self.buf[MSG_APCI] = (self.buf[MSG_APCI] & 0xfc) | 3;
                self.buf[MSG_APCI + 1] = apci_value;
            }
            // Short
            _ => {
                let tmp = self.read_u16_be(MSG_APCI);
                self.write_u16_be(MSG_APCI, (tmp & !0x3C0) | ((apci_value as u16) << 6));
            }
        }
    }

    /// Set the source address in the message
    pub fn set_source_addr(&mut self, addr: IndividualAddress) {
        use offsets::*;
        self.buf[MSG_SOURCE_ADDR..MSG_SOURCE_ADDR + 2].copy_from_slice(addr.as_bytes());
    }

    /// Set the destination address in the message
    ///
    /// This also sets the appropriate flags for the address type and system broadcast
    /// In case of Broadcast and SystemBroadcast the destination address is set to 0
    pub fn set_dest_addr(&mut self, addr: DestinationAddress) {
        use offsets::*;

        match addr {
            DestinationAddress::Individual(a) => {
                self.set_address_type(AddressType::Individual).expect("literal address type is always encodable");
                self.buf[MSG_DEST_ADDR..MSG_DEST_ADDR + 2].copy_from_slice(a.as_bytes());
            }
            DestinationAddress::Group(a) => {
                self.set_address_type(AddressType::Group).expect("literal address type is always encodable");
                self.buf[MSG_DEST_ADDR..MSG_DEST_ADDR + 2].copy_from_slice(a.as_bytes());
            }
            DestinationAddress::Broadcast => {
                self.set_address_type(AddressType::Broadcast).expect("literal address type is always encodable");
            }
            DestinationAddress::SystemBroadcast => {
                self.set_address_type(AddressType::SystemBroadcast).expect("literal address type is always encodable");
            }
            DestinationAddress::ConnectionNr(nr) => {
                self.set_connection_nr(nr);
            }
        }
    }

    /// Set the destination address without touching the address type or system broadcast flags
    pub fn set_dest_addr_raw(&mut self, addr: &[u8; 2]) {
        use offsets::*;
        self.buf[MSG_DEST_ADDR..MSG_DEST_ADDR + 2].copy_from_slice(addr);
    }

    /// Set the connection nr int the message
    ///
    /// This is stored instead of the destination address in the message and
    /// is replaced by the transport layer with the real group address through
    /// the grouap address table (ADT).
    pub fn set_connection_nr(&mut self, conn_nr: u16) {
        use offsets::*;
        self.write_u16_be(MSG_DEST_ADDR, conn_nr);
    }

    /// Set the address type and system broadcast flags in the message.
    ///
    /// In case of Broadcast and SystemBroadcast the destination address is set to 0.
    ///
    /// Returns `Err` if `addr_type` is `AddressType::Other(_)`, which has no
    /// well-defined wire encoding for this field.
    pub fn set_address_type(
        &mut self,
        addr_type: AddressType,
    ) -> Result<(), crate::error::UnrecognizedProtocolCode<u8>> {
        use offsets::*;

        match addr_type {
            AddressType::Individual => {
                self.buf[MSG_ADDR_TYPE] &= !0x80;
                self.ctrl_field_mut().set_sb(SystemBroadcast::NoSysBroadcast);
            }
            AddressType::Group => {
                self.buf[MSG_ADDR_TYPE] |= 0x80;
                self.ctrl_field_mut().set_sb(SystemBroadcast::NoSysBroadcast);
            }
            AddressType::Broadcast => {
                // Broadcast uses group address format (AT=1) with destination 0x0000
                self.buf[MSG_ADDR_TYPE] |= 0x80;
                self.ctrl_field_mut().set_sb(SystemBroadcast::NoSysBroadcast);
                self.buf[MSG_DEST_ADDR..MSG_DEST_ADDR + 2].copy_from_slice(&[0, 0]);
            }
            AddressType::SystemBroadcast => {
                // SystemBroadcast uses group-format addressing with destination
                // 0x0000 (see `get_address_type`, which requires AT=1 alongside
                // SB=SysBroadcast). Spec 03/03/02 §2.3: "address_type = group,
                // destination_address = 0000h".
                self.buf[MSG_ADDR_TYPE] |= 0x80;
                self.ctrl_field_mut().set_sb(SystemBroadcast::SysBroadcast);
                self.buf[MSG_DEST_ADDR..MSG_DEST_ADDR + 2].copy_from_slice(&[0, 0]);
            }
            AddressType::Other(code) => return Err(crate::error::UnrecognizedProtocolCode(code)),
        }

        Ok(())
    }

    /// Set the TPCI value in the message from an enum.
    ///
    /// Note: This method also sets the address type based on the TPCI variant,
    /// even though address type is conceptually part of the network layer.
    /// This is a practical trade-off for message construction convenience.
    pub fn set_tpci(&mut self, tpci: Tpci) {
        let (addr_type, control, numbered, seqno, ctrl_type) = match tpci {
            Tpci::DataBroadcast => (AddressType::Broadcast, DataControl::Data, Numbered::Unnumbered, 0, None),
            Tpci::DataSystemBroadcast => {
                (AddressType::SystemBroadcast, DataControl::Data, Numbered::Unnumbered, 0, None)
            }
            Tpci::DataGroup => (AddressType::Group, DataControl::Data, Numbered::Unnumbered, 0, None),
            Tpci::DataIndividual => (AddressType::Individual, DataControl::Data, Numbered::Unnumbered, 0, None),
            Tpci::DataConnected(seqno) => (AddressType::Individual, DataControl::Data, Numbered::Numbered, seqno, None),
            Tpci::Connect => {
                (AddressType::Individual, DataControl::Control, Numbered::Unnumbered, 0, Some(ControlType::Connect))
            }
            Tpci::Disconnect => {
                (AddressType::Individual, DataControl::Control, Numbered::Unnumbered, 0, Some(ControlType::Disconnect))
            }
            Tpci::Ack(seqno) => {
                (AddressType::Individual, DataControl::Control, Numbered::Numbered, seqno, Some(ControlType::ACK))
            }
            Tpci::Nack(seqno) => {
                (AddressType::Individual, DataControl::Control, Numbered::Numbered, seqno, Some(ControlType::NACK))
            }
        };

        self.set_address_type(addr_type).expect("literal address type is always encodable");
        self.tpci_field_mut().set_dc(control);
        self.tpci_field_mut().set_n(numbered);
        self.tpci_field_mut().set_seqno(seqno);
        if let Some(ctrl_type) = ctrl_type {
            self.tpci_field_mut().set_ctrl_type(ctrl_type);
        }
    }

    /// Set the hop count in the message
    pub fn set_hop_count(&mut self, hop_count: u8) {
        let mut ctrl2 = self.ctrl2_field();
        ctrl2.set_hop_count(hop_count);
        self.buf[offsets::MSG_ROUTE_CNT] = ctrl2.into();
    }

    /// Set the hop count type in the message using the HopCountType enum
    pub fn set_hop_count_type(&mut self, hop_count_type: HopCountType) {
        self.set_hop_count(hop_count_type.into());
    }

    /// Convert an incoming hop count to a HopCountType according to the KNX network layer specification
    pub fn convert_hop_count_to_hop_count_type(&mut self) {
        if self.get_hop_count() == 7 {
            self.set_hop_count_type(HopCountType::Unlimited);
        } else {
            self.set_hop_count_type(HopCountType::Default);
        }
    }

    /// Convert an incoming HopCountType to a hop count according to the KNX network layer specification
    pub fn convert_hop_count_type_to_hop_count(&mut self, default_hop_count: u8) {
        if self.get_hop_count_type() == HopCountType::Unlimited {
            self.set_hop_count(7);
        } else {
            self.set_hop_count(default_hop_count);
        }
    }
}

// ============================================================================
// CemiFormat constructors and methods
// ============================================================================

impl<B: Deref<Target = [u8]>> KnxMessageBuffer<B, CemiFormat> {
    /// Create a new cEMI format message buffer.
    ///
    /// The service type is derived from the cEMI message code (first byte).
    /// The bytes are not validated here; an empty buffer gets the service of
    /// message code 0 and is rejected by [`Self::try_into_internal`].
    pub fn from_cemi(buf: B) -> Self {
        let message_code = buf.first().copied().unwrap_or(0);
        let service_type = ServiceType::from(message_code);
        KnxMessageBuffer {
            service_type,
            buf,
            access_source: AccessSource::Default,
            outgoing_tl_seq: None,
            required_security: RequiredSecurity::Unspecified,
            tool_access_required: false,
            _format: PhantomData,
        }
    }

    /// Get the cEMI message code byte.
    pub fn message_code(&self) -> u8 {
        self.buf[0]
    }

    /// Get the additional info length.
    pub fn additional_info_len(&self) -> usize {
        self.buf[1] as usize
    }

    /// Get the additional info bytes.
    pub fn additional_info(&self) -> &[u8] {
        let len = self.additional_info_len();
        &self.buf[2..2 + len]
    }

    /// Get the cEMI frame data (after message code + additional info).
    pub fn frame_data(&self) -> &[u8] {
        let start = 2 + self.additional_info_len();
        &self.buf[start..]
    }
}

/// cEMI expansion size: msg_code(1) + add_info_len(1) + ctrl2(1) = 3 bytes
pub const CEMI_EXPANSION: usize = 3;

// ============================================================================
// Format conversions
// ============================================================================

impl<B: MessageBuffer> KnxMessageBuffer<B, CemiFormat> {
    /// Convert from cEMI format to internal format.
    ///
    /// Rewrites the L_Data bytes in place using the shared codec, retaining
    /// the wrapper's service and security metadata.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::Format`] if the bytes are not a complete cEMI
    /// L_Data frame; see [`cemi_to_knx_message`].
    pub fn try_into_internal(self) -> Result<KnxMessageBuffer<B, InternalFormat>, ParseError> {
        // Only the bytes are converted; metadata may have been set by a layer
        // after from_cemi() and must not be reconstructed from the wire code.
        Ok(KnxMessageBuffer {
            service_type: self.service_type,
            buf: cemi_to_knx_message(self.buf)?,
            access_source: self.access_source,
            outgoing_tl_seq: self.outgoing_tl_seq,
            required_security: self.required_security,
            tool_access_required: self.tool_access_required,
            _format: PhantomData,
        })
    }
}

impl<B: MessageBuffer> KnxMessageBuffer<B, InternalFormat> {
    /// Convert from internal format to cEMI format.
    ///
    /// The cEMI message code is derived from the service type.
    /// This uses headroom to prepend the cEMI header bytes.
    /// Requires at least [`CEMI_EXPANSION`] bytes of headroom.
    ///
    /// # Panics
    /// Panics if insufficient headroom is available.
    pub fn into_cemi(mut self) -> KnxMessageBuffer<B, CemiFormat> {
        let knx_len = self.buf.len();
        self.buf.grow_front(CEMI_EXPANSION);
        write_cemi_header(&mut self.buf, knx_len, self.service_type.into());

        KnxMessageBuffer {
            service_type: self.service_type,
            buf: self.buf,
            access_source: self.access_source,
            outgoing_tl_seq: self.outgoing_tl_seq,
            required_security: self.required_security,
            tool_access_required: self.tool_access_required,
            _format: PhantomData,
        }
    }

    /// Try to convert from internal format to cEMI format.
    ///
    /// Returns `Err` if insufficient headroom is available.
    pub fn try_into_cemi(
        self,
    ) -> Result<KnxMessageBuffer<B, CemiFormat>, (Self, crate::messages::buffers::BufferError)> {
        let headroom = self.buf.headroom();
        if headroom < CEMI_EXPANSION {
            return Err((self, crate::messages::buffers::BufferError::InsufficientHeadroom {
                requested: CEMI_EXPANSION,
                available: headroom,
            }));
        }

        Ok(self.into_cemi())
    }
}

// ============================================================================
// Tp1Format constructors (basic, conversions can be added later)
// ============================================================================

impl<B: Deref<Target = [u8]>> KnxMessageBuffer<B, Tp1Format> {
    /// Create a new KnxMessageBuffer wrapping a TP1-formatted buffer.
    pub fn from_tp1(buf: B, service_type: ServiceType) -> Self {
        KnxMessageBuffer {
            service_type,
            buf,
            access_source: AccessSource::Default,
            outgoing_tl_seq: None,
            required_security: RequiredSecurity::Unspecified,
            tool_access_required: false,
            _format: PhantomData,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctrl2_fields_preserve_independent_bits() {
        for group in [false, true] {
            for hop in 0..8 {
                for eff in 0..16 {
                    let raw = if group { 128 } else { 0 } + hop * 16 + eff;
                    let mut frame = [0u8; 8];
                    frame[offsets::MSG_ADDR_TYPE] = raw;
                    let mut message = KnxMessageBuffer::from_buffer(frame.as_mut_slice());
                    let ctrl2 = message.ctrl2_field();
                    assert_eq!(ctrl2.is_group_addressed(), group);
                    assert_eq!(ctrl2.hop_count(), hop);
                    assert_eq!(ctrl2.extended_frame_format(), eff);
                    assert_eq!(ctrl2.ccm_at(), if group { 128 } else { 0 } + eff);
                    assert_eq!(message.get_hop_count_type(), HopCountType::from(hop));

                    for replacement in 0..8 {
                        message.set_hop_count(replacement);
                        assert_eq!(message.get_hop_count(), replacement);
                        assert_eq!(message.ctrl2_field().ccm_at(), ctrl2.ccm_at());
                    }
                    let mut changed = ctrl2;
                    changed.set_group_addressed(!group);
                    assert_eq!(changed.is_group_addressed(), !group);
                    assert_eq!(changed.hop_count(), hop);
                    assert_eq!(changed.extended_frame_format(), eff);
                }
            }
        }
    }

    // 1. Standard Group Value Write frame (switching off a light)
    // Format: Length + Service code + Control byte 1/2 + Destination address + Source address + NPDU length + TPCI/APCI + Data
    const GROUP_VALUE_WRITE: &[u8] = &[
        0xBC, // Control byte 1: 10111100 (Standard frame, priority 3, no repetition, broadcast)
        0x11, 0x22, // Source address: 1.1.34 (physical address)
        0x11, 0x01, // Destination address: 1/1/1 (group address in 3-level format)
        0x80, // Control byte 2: 10000000 (AT: Group address, default hop count, no eff)
        0x00, // TPCI: 000000 (Unnumbered data packet), short APCI + data (binary value 0)
        0x80,
    ];

    // 2. Group Value Read frame (reading the state of a group address)
    const GROUP_VALUE_READ: &[u8] = &[
        0xBC, // Control byte 1: 10111100 (Standard frame, priority 3, no repetition, broadcast)
        0x11, 0x02, // Destination address: 1/1/2 (group address)
        0x11, 0x22, // Source address: 1.1.34 (physical address)
        0x80, // Control byte 2: 10000000 (AT: Group address, default hop count, no eff)
        0x00, // TPCI: 000000 (Unnumbered data packet), short APCI + data (binary value 0)
        0x00,
    ];

    // 3. Memory write
    const MEMORY_WRITE: &[u8] = &[
        0xBC, // Control byte 1: 10111100 (Standard frame, priority 3, no repetition, broadcast)
        0x11, 0x22, // Source address: 1.1.34 (physical address)
        0x11, 0x23, // Destination address: 1.1.35 (physical address)
        0x00, // Control byte 2: 00000000 (AT: Individual address, default hop count, no eff)
        0x46, // TPCI: 010001 (Numbered data packet, seqno 1), first 2 bits of APCI: 10 (Memory write)
        0x84, // APCI: (10) 10 (Memory write) 000100 (4 bytes)
        0x80, 0x00, // Address: 0x8000
        0x01, 0x02, 0x03, 0x04, // Data: 0x01020304
    ];

    // 4. Property value read
    const PROPERTY_VALUE_READ: &[u8] = &[
        0xBC, // Control byte 1: 10111100 (Standard frame, priority 3, no repetition, broadcast)
        0x11, 0x22, // Source address: 1.1.34 (physical address)
        0x11, 0x23, // Destination address: 1.1.35 (physical address)
        0x00, // Control byte 2: 00000000 (AT: Individual address, default hop count, no eff)
        0x47, // TPCI: 010001 (Numbered data packet, seqno 1), first 2 bits of APCI: 11 (Escape)
        0xD5, // APCI: (11) 11 (Escape) 010101 (Property Value Read)
        0x01, // Object index: 1
        0x02, // Property ID: 2
        0x10, // Number of elements: 1, start index upper 4 bits: 0
        0x00, // Start index lower 8 bits: 0
        0x01, 0x02, 0x03, 0x04, // Data: 0x01020304
    ];

    // 5. System network parameter read
    const SYSTEM_NETWORK_PARAMETER_READ: &[u8] = &[
        0xAC, // Control byte 1: 10101100 (Standard frame, priority 3, no repetition, system broadcast)
        0x11, 0x22, // Source address: 1.1.34 (physical address)
        0x00, 0x00, // Destination address: 0/0/0 (broadcast)
        0x80, // Control byte 2: 10000000 (AT: Group address, default hop count, no eff)
        0x01, // TPCI: 000000 (Unnumbered data packet), first 2 bits of APCI: 01 (Extended)
        0xC8, // APCI: (01) 11 (Extended) 001000 (System Network Parameter Read)
        0x00, 0x01, // Object type: 1
        0x00, 0x00, // PID: 0
        0x55, // Operand: 0x55
    ];

    // 6. Function property command
    const FUNCTION_PROPERTY_COMMAND: &[u8] = &[
        0xBC, // Control byte 1: 10101100 (Standard frame, priority 3, no repetition, system broadcast)
        0x11, 0x22, // Source address: 1.1.34 (physical address)
        0x11, 0x23, // Destination address: 1.1.35 (physical address)
        0x00, // Control byte 2: 00000000 (AT: Individual address, default hop count, no eff)
        0x46, // TPCI: 010001 (Numbered data packet, seqno 1), first 2 bits of APCI: 10 (User)
        0xC7, // APCI: (10) 11 (User) 000111 (Function Property Command)
        0x01, // Object index: 1
        0x02, // Property ID: 2
        0x01, 0x02, 0x03, 0x04, // Data: 0x01020304
    ];

    // 7. Function property state read
    const FUNCTION_PROPERTY_STATE_READ: &[u8] = &[
        0xBC, // Control byte 1: Standard frame, priority 3
        0x11, 0x22, // Source address: 1.1.34
        0x11, 0x23, // Destination address: 1.1.35
        0x00, // Control byte 2: Individual address
        0x46, // TPCI: Numbered data packet seqno 1, first 2 bits of APCI: 10 (User)
        0xC8, // APCI: (10) 11 (User) 001000 (Function Property State Read)
        0x01, // Object index: 1
        0x02, // Property ID: 2
        0x01, 0x02, 0x03, 0x04, // Data: 0x01020304
    ];

    // 8. Function property state response
    const FUNCTION_PROPERTY_STATE_RESPONSE: &[u8] = &[
        0xBC, // Control byte 1: Standard frame, priority 3
        0x11, 0x22, // Source address: 1.1.34
        0x11, 0x23, // Destination address: 1.1.35
        0x00, // Control byte 2: Individual address
        0x46, // TPCI: Numbered data packet seqno 1, first 2 bits of APCI: 10 (User)
        0xC9, // APCI: (10) 11 (User) 001001 (Function Property State Response)
        0x01, // Object index: 1
        0x02, // Property ID: 2
        0x00, // Return code: 0 (success)
        0x01, 0x02, 0x03, 0x04, // Data: 0x01020304
    ];

    // Collection of all KNX TP1 test frames for easy iteration
    pub const KNX_TP1_TEST_FRAMES: &[&[u8]] = &[
        GROUP_VALUE_WRITE,
        GROUP_VALUE_READ,
        MEMORY_WRITE,
        PROPERTY_VALUE_READ,
        SYSTEM_NETWORK_PARAMETER_READ,
        FUNCTION_PROPERTY_COMMAND,
        FUNCTION_PROPERTY_STATE_READ,
        FUNCTION_PROPERTY_STATE_RESPONSE,
    ];

    #[test]
    fn test_apci() {
        const EXPECTED_APCIS: &[ApciCode] = &[
            ApciCode::GroupValueWrite,
            ApciCode::GroupValueRead,
            ApciCode::MemoryWrite,
            ApciCode::PropertyValueRead,
            ApciCode::SystemNetworkParameterRead,
            ApciCode::FunctionPropertyCommand,
            ApciCode::FunctionPropertyStateRead,
            ApciCode::FunctionPropertyStateResponse,
        ];

        for (t, e) in KNX_TP1_TEST_FRAMES.iter().zip(EXPECTED_APCIS.iter()) {
            let msg = KnxMessageBuffer::new(*t, ServiceType::L_Data_Ind);
            assert_eq!(msg.get_apci_code(), *e, "APCI code mismatch for test frame: {:x?}", t);
        }
    }

    #[test]
    fn test_decode_apci_code_matches_get_apci_code() {
        const EXPECTED_APCIS: &[ApciCode] = &[
            ApciCode::GroupValueWrite,
            ApciCode::GroupValueRead,
            ApciCode::MemoryWrite,
            ApciCode::PropertyValueRead,
            ApciCode::SystemNetworkParameterRead,
            ApciCode::FunctionPropertyCommand,
            ApciCode::FunctionPropertyStateRead,
            ApciCode::FunctionPropertyStateResponse,
        ];

        for (t, e) in KNX_TP1_TEST_FRAMES.iter().zip(EXPECTED_APCIS.iter()) {
            let result = decode_apci_code(t);
            assert_eq!(result, Some(*e), "decode_apci_code mismatch for test frame: {:x?}", t);
        }
    }

    #[test]
    fn test_decode_apci_code_too_short() {
        assert_eq!(decode_apci_code(&[0; 7]), None);
        assert!(decode_apci_code(&[0; 8]).is_some());
    }

    #[test]
    fn test_tpci() {
        const EXPECTED_TPCIS: &[Option<Tpci>] = &[
            Some(Tpci::DataGroup),
            Some(Tpci::DataGroup),
            Some(Tpci::DataConnected(1)),
            Some(Tpci::DataConnected(1)),
            Some(Tpci::DataSystemBroadcast),
            Some(Tpci::DataConnected(1)),
            Some(Tpci::DataConnected(1)),
            Some(Tpci::DataConnected(1)),
        ];

        for (t, e) in KNX_TP1_TEST_FRAMES.iter().zip(EXPECTED_TPCIS.iter()) {
            let msg = KnxMessageBuffer::new(*t, ServiceType::L_Data_Ind);
            assert_eq!(msg.get_tpci(), *e, "TPCI code mismatch for test frame: {:x?}", t);
        }
    }

    #[test]
    fn test_set_get_apci_network_parameter_info_report() {
        // NetworkParameterInfoReport is the escaped-category APCI 0x3DB
        // (03/03/07 §3.2.8, Figure 18). Verify round-trip through
        // set_apci_code / get_apci_code produces the expected wire
        // bytes 0x03, 0xDB.
        let mut buf = [0u8; 16];
        let mut msg = KnxMessageBuffer::new(&mut buf[..], ServiceType::T_Broadcast_Req);

        msg.set_apci_code(ApciCode::NetworkParameterInfoReport);

        assert_eq!(msg.buf[6] & 0x03, 0x03, "escaped category low 2 bits");
        assert_eq!(msg.buf[7], 0xDB, "escaped APCI byte");
        assert_eq!(msg.get_apci_code(), ApciCode::NetworkParameterInfoReport);
    }

    #[test]
    fn test_set_get_apci_short_codes() {
        // Test all short APCI codes (0-15)
        let short_codes = [
            ApciCode::GroupValueRead,
            ApciCode::GroupValueResponse,
            ApciCode::GroupValueWrite,
            ApciCode::IndividualAddressWrite,
            ApciCode::IndividualAddressRead,
            ApciCode::IndividualAddressResponse,
            ApciCode::AdcRead,
            ApciCode::AdcResponse,
            ApciCode::MemoryRead,
            ApciCode::MemoryReadResponse,
            ApciCode::MemoryWrite,
            //ApciCode::UserMessage,
            ApciCode::DeviceDescriptorRead,
            ApciCode::DeviceDescriptorResponse,
            ApciCode::Restart,
            //ApciCode::Escape,
        ];

        for code in &short_codes {
            let mut buf = [0u8; 16];
            let mut msg = KnxMessageBuffer::new(&mut buf[..], ServiceType::T_GroupData_Req);

            // Set the APCI code
            msg.set_apci_code(*code);

            // Read it back
            let read_code = msg.get_apci_code();

            assert_eq!(
                read_code, *code,
                "APCI code mismatch for {:?}. Bytes at APCI position: {:02x} {:02x}",
                code, msg.buf[6], msg.buf[7]
            );
        }
    }

    #[test]
    fn test_tpci_octet_round_trip() {
        // Control PDUs carry the complete octet; the address type is
        // irrelevant to them but required by the signature.
        for (tpci, octet) in [
            (Tpci::Connect, 0x80),
            (Tpci::Disconnect, 0x81),
            (Tpci::Ack(0), 0xC2),
            (Tpci::Ack(5), 0xD6),
            (Tpci::Nack(15), 0xFF),
            (Tpci::DataConnected(3), 0x4C),
        ] {
            assert_eq!(tpci.octet(), octet, "{:?}", tpci);
            assert_eq!(Tpci::from_octet(octet, AddressType::Individual), Some(tpci));
        }

        // Unnumbered data: octet 00h, shape decided by the address
        // type; APCI bits in positions 1..0 must not disturb it.
        assert_eq!(Tpci::from_octet(0x02, AddressType::Group), Some(Tpci::DataGroup));
        assert_eq!(Tpci::from_octet(0x00, AddressType::Broadcast), Some(Tpci::DataBroadcast));

        // Reserved combinations: unnumbered data with bits 5..2 set,
        // unnumbered control beyond Connect/Disconnect.
        assert_eq!(Tpci::from_octet(0x04, AddressType::Group), None);
        assert_eq!(Tpci::from_octet(0x82, AddressType::Individual), None);
    }

    #[test]
    fn test_apci_wire10_spot_values() {
        // One representative per wire family, values straight from
        // 03/03/07 §3 / AN163.
        assert_eq!(ApciCode::MemoryRead.wire10_base(), 0x200);
        assert_eq!(ApciCode::Restart.wire10_base(), 0x380);
        assert_eq!(ApciCode::PropertyExtValueRead.wire10_base(), 0x1CC);
        assert_eq!(ApciCode::MemoryExtendedWrite.wire10_base(), 0x1FB);
        assert_eq!(ApciCode::UserMemoryRead.wire10_base(), 0x2C0);
        assert_eq!(ApciCode::FilterTableOpen.wire10_base(), 0x3C0);
        assert_eq!(ApciCode::RouterMemoryWrite.wire10_base(), 0x3CA);
        assert_eq!(ApciCode::KeyWrite.wire10_base(), 0x3D3);
        assert_eq!(ApciCode::SystemNetworkParameterWrite.wire10_base(), 0x1CA);
        assert_eq!(ApciCode::UserMemoryBitWrite.wire10_base(), 0x2C4);
        assert_eq!(ApciCode::DomainAddressSelectiveRead.wire10_base(), 0x3E3);
        assert_eq!(ApciCode::NetworkParameterWrite.wire10_base(), 0x3E4);
        assert_eq!(ApciCode::LinkWrite.wire10_base(), 0x3E7);
        assert_eq!(ApciCode::SecureService.wire10_base(), 0x3F1);

        assert_eq!(ApciCode::from_wire10(0x200), ApciCode::MemoryRead);
        // A short service's payload bits must not disturb the decode.
        assert_eq!(ApciCode::from_wire10(0x209), ApciCode::MemoryRead);
        assert_eq!(ApciCode::from_wire10(0x3D3), ApciCode::KeyWrite);
        assert_eq!(ApciCode::from_wire10(0x2C0), ApciCode::UserMemoryRead);
        assert_eq!(ApciCode::from_wire10(0x1CC), ApciCode::PropertyExtValueRead);
        assert_eq!(ApciCode::from_wire10(0x3C2), ApciCode::FilterTableResponse);
    }

    #[test]
    fn test_apci_wire10_round_trip() {
        // Every named service must survive code → wire → code.
        // UserMessage and Escape are family markers, not services
        // (their wire words decode to the family's code-0 member), and
        // Empty shares GroupValueRead's code — all three are excluded.
        let services = [
            ApciCode::GroupValueRead,
            ApciCode::GroupValueResponse,
            ApciCode::GroupValueWrite,
            ApciCode::IndividualAddressWrite,
            ApciCode::IndividualAddressRead,
            ApciCode::IndividualAddressResponse,
            ApciCode::AdcRead,
            ApciCode::AdcResponse,
            ApciCode::MemoryRead,
            ApciCode::MemoryReadResponse,
            ApciCode::MemoryWrite,
            ApciCode::DeviceDescriptorRead,
            ApciCode::DeviceDescriptorResponse,
            ApciCode::Restart,
            ApciCode::SystemNetworkParameterRead,
            ApciCode::SystemNetworkParameterResponse,
            ApciCode::SystemNetworkParameterWrite,
            ApciCode::PropertyExtValueRead,
            ApciCode::PropertyExtValueResponse,
            ApciCode::PropertyExtValueWriteCon,
            ApciCode::PropertyExtValueWriteConRes,
            ApciCode::PropertyExtValueWriteUnCon,
            ApciCode::PropertyExtValueInfoReport,
            ApciCode::PropertyExtDescriptionRead,
            ApciCode::PropertyExtDescriptionResponse,
            ApciCode::MemoryExtendedWrite,
            ApciCode::MemoryExtendedWriteResponse,
            ApciCode::MemoryExtendedRead,
            ApciCode::MemoryExtendedReadResponse,
            ApciCode::FunctionPropertyExtCommand,
            ApciCode::FunctionPropertyExtStateRead,
            ApciCode::FunctionPropertyExtStateResponse,
            ApciCode::UserMemoryRead,
            ApciCode::UserMemoryResponse,
            ApciCode::UserMemoryWrite,
            ApciCode::UserMemoryBitWrite,
            ApciCode::UserManufacturerInfoRead,
            ApciCode::UserManufacturerInfoResponse,
            ApciCode::FunctionPropertyCommand,
            ApciCode::FunctionPropertyStateRead,
            ApciCode::FunctionPropertyStateResponse,
            ApciCode::FilterTableOpen,
            ApciCode::FilterTableRead,
            ApciCode::FilterTableResponse,
            ApciCode::FilterTableWrite,
            ApciCode::RouterMemoryRead,
            ApciCode::RouterMemoryResponse,
            ApciCode::RouterMemoryWrite,
            ApciCode::MemoryBitWrite,
            ApciCode::AuthorizeRequest,
            ApciCode::AuthorizeResponse,
            ApciCode::KeyWrite,
            ApciCode::KeyResponse,
            ApciCode::PropertyValueRead,
            ApciCode::PropertyValueResponse,
            ApciCode::PropertyValueWrite,
            ApciCode::PropertyDescriptionRead,
            ApciCode::PropertyDescriptionResponse,
            ApciCode::DomainAddressSelectiveRead,
            ApciCode::NetworkParameterWrite,
            ApciCode::LinkRead,
            ApciCode::LinkResponse,
            ApciCode::LinkWrite,
            ApciCode::NetworkParameterInfoReport,
            ApciCode::IndividualAddressSerialNumberRead,
            ApciCode::IndividualAddressSerialNumberResponse,
            ApciCode::IndividualAddressSerialNumberWrite,
            ApciCode::DomainAddressWrite,
            ApciCode::DomainAddressRead,
            ApciCode::DomainAddressResponse,
            ApciCode::DomainAddressSerialNumberRead,
            ApciCode::DomainAddressSerialNumberResponse,
            ApciCode::DomainAddressSerialNumberWrite,
            ApciCode::SecureService,
        ];
        for code in services {
            assert_eq!(
                ApciCode::from_wire10(code.wire10_base()),
                code,
                "wire10 round trip failed for {:?} (wire 0x{:03X})",
                code,
                code.wire10_base()
            );
        }
    }
}
