//! Common External Message Interface (cEMI) message format
//!
//! cEMI is used in KNX/IP and USB interfaces to encapsulate KNX telegrams,
//! local management frames, and transport layer frames. This module provides
//! parsing and serialization for cEMI L_Data frames, cEMI Local Management
//! frames (M_PropRead/M_PropWrite), and cEMI Transport Layer frames
//! (T_Data_Individual/T_Data_Connected).
//!
//! ## cEMI L_Data Frame Structure
//! ```text
//! Byte 0:      Message Code (0x11 = L_Data.req, 0x29 = L_Data.ind, 0x2e = L_Data.con)
//! Byte 1:      Additional Info Length (usually 0x00)
//! Byte 2+N:    Additional Info (N bytes, where N = Additional Info Length)
//! Byte 2+N:    Control Field 1
//! Byte 3+N:    Control Field 2
//! Byte 4+N:    Source Address (2 bytes)
//! Byte 6+N:    Destination Address (2 bytes)
//! Byte 8+N:    NPDU Length
//! Byte 9+N:    TPCI/APCI + Data
//! ```
//!
//! ## cEMI Transport Layer Frame Structure (KNX spec 03/06/03 §4.1.6)
//!
//! These frames carry transport layer data directly, without network layer
//! addressing. Used in cEMI Transport Layer mode over Device Management
//! connections (KNX spec 03/08/03 §2.6). Unlike L_Data frames, they have
//! no source/destination addresses — just 6 reserved zero bytes in their place.
//!
//! ```text
//! Byte 0:      Message Code (0x4A = T_Data_Individual.req, 0x94 = .ind,
//!                            0x41 = T_Data_Connected.req, 0x89 = .ind)
//! Byte 1:      Additional Info Length (usually 0x00)
//! Bytes 2+N:   Additional Info (N bytes)
//! Bytes 2+N..8+N: Reserved (6 zero bytes, no source/destination addresses)
//! Byte 8+N:    TPDU Length (L)
//! Bytes 9+N:   TPDU (L bytes: TPCI/APCI + data)
//! ```
//!
//! ## cEMI Local Management Frame Structure
//! ```text
//! Byte 0:      Message Code (0xFC = M_PropRead.req, 0xFB = .con, 0xF6 = M_PropWrite.req, 0xF5 = .con)
//! Bytes 1-2:   Object Type (u16, big-endian)
//! Byte 3:      Object Instance (1-based)
//! Byte 4:      Property ID
//! Bytes 5-6:   Count (4 bits) | Start Index (12 bits)
//! Bytes 7+:    Data (present for writes and read responses)
//! ```

use core::mem;

use zerocopy::{
    FromBytes, Immutable, IntoBytes, KnownLayout, SplitByteSlice, SplitByteSliceMut, Unaligned, big_endian::U16,
};

use crate::{
    messages::{buffers::MessageBuffer, error::ParseError, knx::ServiceType},
    util::packets::*,
};

// ============================================================================
// MESSAGE CODE
// ============================================================================

create_protocol_enum!(
    /// cEMI Message Code
    #[derive(Eq, PartialEq, Copy, Clone)]
    pub enum CemiMessageCode: u8 {
        LDataReq, 0x11, "L_Data.req";
        LDataCon, 0x2e, "L_Data.con";
        LDataInd, 0x29, "L_Data.ind";
        LRawReq, 0x10, "L_Raw.req";
        LRawCon, 0x2F, "L_Raw.con";
        LRawInd, 0x2D, "L_Raw.ind";
        LBusmonInd, 0x2B, "L_Busmon.ind";
        LPollDataReq, 0x13, "L_Poll_Data.req";
        LPollDataCon, 0x25, "L_Poll_Data.con";
        MPropReadCon, 0xFB, "M_PropRead.con";
        MPropReadReq, 0xFC, "M_PropRead.req";
        MPropWriteCon, 0xF5, "M_PropWrite.con";
        MPropWriteReq, 0xF6, "M_PropWrite.req";
        MPropInfoInd, 0xF7, "M_PropInfo.ind";
        MResetInd, 0xF0, "M_Reset.ind";
        MResetReq, 0xF1, "M_Reset.req";
        MFuncPropCommandReq, 0xF8, "M_FuncPropCommand.req";
        MFuncPropStateReadReq, 0xF9, "M_FuncPropStateRead.req";
        MFuncPropCommandCon, 0xFA, "M_FuncPropCommand.con";
        TDataConnectedReq, 0x41, "T_Data_Connected.req";
        TDataIndividualReq, 0x4A, "T_Data_Individual.req";
        TDataConnectedInd, 0x89, "T_Data_Connected.ind";
        TDataConnectedCon, 0x8E, "T_Data_Connected.con";
        TDataIndividualInd, 0x94, "T_Data_Individual.ind";
        _, "Unknown cEMI message code 0x{:x}";
    }
);

impl CemiMessageCode {
    /// Convert to ServiceType (only meaningful for L_Data message codes).
    pub fn to_service_type(self) -> ServiceType {
        match self {
            CemiMessageCode::LDataReq => ServiceType::L_Data_Req,
            CemiMessageCode::LDataCon => ServiceType::L_Data_Con,
            CemiMessageCode::LDataInd => ServiceType::L_Data_Ind,
            _ => ServiceType::L_Data_Ind, // Default fallback for non-L_Data codes
        }
    }

    /// Create from ServiceType
    pub fn from_service_type(service_type: ServiceType) -> Self {
        match service_type {
            ServiceType::L_Data_Req => CemiMessageCode::LDataReq,
            ServiceType::L_Data_Con => CemiMessageCode::LDataCon,
            ServiceType::L_Data_Ind => CemiMessageCode::LDataInd,
            _ => CemiMessageCode::LDataInd, // Default fallback for other types
        }
    }

    /// Return the corresponding .con (confirmation) code for a .req code.
    ///
    /// For local management codes: M_PropRead.req → M_PropRead.con, etc.
    /// Returns `None` for codes that are not request codes.
    pub fn to_confirmation(self) -> Option<Self> {
        match self {
            CemiMessageCode::MPropReadReq => Some(CemiMessageCode::MPropReadCon),
            CemiMessageCode::MPropWriteReq => Some(CemiMessageCode::MPropWriteCon),
            // Both function property requests are confirmed by the one
            // code 03/06/03 §4.1.7.4 gives them.
            CemiMessageCode::MFuncPropCommandReq | CemiMessageCode::MFuncPropStateReadReq => {
                Some(CemiMessageCode::MFuncPropCommandCon)
            }
            _ => None,
        }
    }

    /// Return the corresponding .ind code for a transport layer .req code.
    ///
    /// T_Data_Individual.req → T_Data_Individual.ind, etc.
    /// Returns `None` for codes that are not transport layer request codes.
    pub fn to_indication(self) -> Option<Self> {
        match self {
            CemiMessageCode::TDataIndividualReq => Some(CemiMessageCode::TDataIndividualInd),
            CemiMessageCode::TDataConnectedReq => Some(CemiMessageCode::TDataConnectedInd),
            _ => None,
        }
    }

    /// Returns `true` if this is a cEMI Transport Layer message code.
    pub fn is_transport_layer(self) -> bool {
        matches!(
            self,
            CemiMessageCode::TDataIndividualReq
                | CemiMessageCode::TDataIndividualInd
                | CemiMessageCode::TDataConnectedReq
                | CemiMessageCode::TDataConnectedInd
                | CemiMessageCode::TDataConnectedCon
        )
    }
}

create_protocol_enum!(
    /// Error code in the data of a negative `M_PropRead.con` or
    /// `M_PropWrite.con`, which has an element count of 0 (03/06/03
    /// §4.1.7.3.7.2, Table 14).
    #[derive(Eq, PartialEq, Copy, Clone)]
    pub enum CemiErrorCode: u8 {
        Unspecified, 0x00, "Unspecified error";
        OutOfRange, 0x01, "Out of range";
        OutOfMaxRange, 0x02, "Out of maximum range";
        OutOfMinRange, 0x03, "Out of minimum range";
        MemoryError, 0x04, "Memory error";
        ReadOnly, 0x05, "Read only";
        IllegalCommand, 0x06, "Illegal command";
        VoidDatapoint, 0x07, "Void datapoint";
        TypeConflict, 0x08, "Type conflict";
        IndexRange, 0x09, "Property index range error";
        TemporarilyNotWriteable, 0x0A, "Value temporarily not writeable";
        _, "Unknown cEMI error code 0x{:x}";
    }
);

// ============================================================================
// ADDITIONAL INFORMATION
// ============================================================================

create_protocol_enum!(
    /// Type of one piece of additional information (03/06/03 §4.1.4.3.1).
    #[derive(Eq, PartialEq, Copy, Clone)]
    pub enum AdditionalInfoType: u8 {
        PlMedium, 0x01, "PL medium information";
        RfMedium, 0x02, "RF medium information";
        BusmonitorStatus, 0x03, "Busmonitor status info";
        RelativeTimestamp, 0x04, "Timestamp relative";
        TimeDelay, 0x05, "Time delay until sending";
        ExtendedTimestamp, 0x06, "Extended relative timestamp";
        BiBat, 0x07, "BiBat information";
        RfMulti, 0x08, "RF Multi information";
        PreamblePostamble, 0x09, "Preamble and postamble";
        RfFastAck, 0x0A, "RF Fast Ack information";
        Manufacturer, 0xFE, "Manufacturer specific data";
        _, "Unknown additional information 0x{:x}";
    }
);

/// One piece of additional information, without its type and length octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdditionalInfo<'a> {
    pub info_type: AdditionalInfoType,
    pub data: &'a [u8],
}

impl AdditionalInfo<'_> {
    /// Octets of the type and length in front of the data.
    pub const HEADER_LEN: usize = 2;
}

/// Goes through the additional information of a cEMI frame (03/06/03
/// §4.1.4.3), given the octets that follow the length octet `AddIL`.
///
/// It ends before a piece that does not fit into the rest; [`rest`](Self::rest)
/// then holds the octets that were not understood.
#[derive(Debug, Clone)]
pub struct AdditionalInfoIter<'a> {
    rest: &'a [u8],
}

impl<'a> AdditionalInfoIter<'a> {
    pub fn new(additional_info: &'a [u8]) -> Self {
        Self { rest: additional_info }
    }

    /// What has not been returned yet. Empty after the last piece of well
    /// formed additional information.
    pub fn rest(&self) -> &'a [u8] {
        self.rest
    }
}

impl<'a> Iterator for AdditionalInfoIter<'a> {
    type Item = AdditionalInfo<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let [info_type, len, data @ ..] = self.rest else { return None };
        let (data, rest) = data.split_at_checked(usize::from(*len))?;

        self.rest = rest;

        Some(AdditionalInfo { info_type: AdditionalInfoType::from(*info_type), data })
    }
}

/// Status that comes with a frame in bus monitor mode
/// ([`AdditionalInfoType::BusmonitorStatus`], 03/06/03 §4.1.5.8.1).
///
/// An interface need not support all of it and leaves the rest at 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct BusmonitorStatus {
    pub frame_error: bool,
    pub bit_error: bool,
    pub parity_error: bool,
    /// Bit 4, the overflow flag. The standard also calls it "don't care".
    pub overflow: bool,
    /// At least one frame or part of one was lost before this one.
    pub lost: bool,
    /// Number of the frame, modulo 8.
    pub sequence_number: u8,
}

impl From<u8> for BusmonitorStatus {
    fn from(status: u8) -> Self {
        Self {
            frame_error: status & 0x80 != 0,
            bit_error: status & 0x40 != 0,
            parity_error: status & 0x20 != 0,
            overflow: status & 0x10 != 0,
            lost: status & 0x08 != 0,
            sequence_number: status & 0x07,
        }
    }
}

create_protocol_enum!(
    /// Strength of a received RF signal in [`RfMediumInfo`].
    #[derive(Eq, PartialEq, Copy, Clone)]
    pub enum RfSignalStrength: u8 {
        Void, 0b00, "Not measured";
        Weak, 0b01, "Weak";
        Medium, 0b10, "Medium";
        Strong, 0b11, "Strong";
        _, "Unknown signal strength 0x{:x}";
    }
);

/// What an RF frame has beyond the fields of `L_Data`
/// ([`AdditionalInfoType::RfMedium`], 03/06/03 §4.1.4.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RfMediumInfo {
    /// The frame was routed by a coupler already.
    pub route_last: bool,
    /// Signal strength at the interface.
    pub received_strength: RfSignalStrength,
    /// Lowest signal strength a retransmitter saw on the way.
    pub retransmitter_strength: RfSignalStrength,
    pub battery_ok: bool,
    /// The sender only transmits.
    pub unidirectional: bool,
    /// Serial number or domain address, according to the system broadcast
    /// flag of control field 1.
    pub serial_or_domain: [u8; 6],
    /// Data Link Layer frame number, FFh for none.
    pub frame_number: u8,
}

impl RfMediumInfo {
    /// Octets of the information.
    pub const LEN: usize = 8;

    pub fn parse(data: &[u8]) -> Option<Self> {
        let &[info, s0, s1, s2, s3, s4, s5, frame_number] = data else { return None };

        Some(Self {
            route_last: info & 0x80 != 0,
            received_strength: ((info >> 4) & 0x03).into(),
            retransmitter_strength: ((info >> 2) & 0x03).into(),
            battery_ok: info & 0x02 != 0,
            unidirectional: info & 0x01 != 0,
            serial_or_domain: [s0, s1, s2, s3, s4, s5],
            frame_number,
        })
    }
}

// ============================================================================
// CEMI L_DATA
// ============================================================================

/// Parsed cEMI L_Data frame
///
/// This represents a cEMI frame that encapsulates a KNX telegram.
/// The additional_info and data fields contain slices into the original buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CemiLData<B: SplitByteSlice = &'static [u8]> {
    /// Message code (L_Data.req, L_Data.ind, L_Data.con)
    pub message_code: CemiMessageCode,
    /// Additional info (usually empty, preserved as opaque bytes)
    pub additional_info: B,
    /// The KNX frame data (control fields, addresses, TPCI/APCI, data)
    pub data: B,
}

impl<B: SplitByteSlice> CemiLData<B> {
    /// Create a new cEMI L_Data frame
    pub fn new(message_code: CemiMessageCode, additional_info: B, data: B) -> Self {
        Self { message_code, additional_info, data }
    }

    /// Get the message code
    pub fn message_code(&self) -> CemiMessageCode {
        self.message_code
    }

    /// Get the additional info
    pub fn additional_info(&self) -> &[u8] {
        self.additional_info.deref()
    }

    /// Get the KNX frame data
    pub fn data(&self) -> &[u8] {
        self.data.deref()
    }
}

impl<B: SplitByteSlice> ParsablePacket<B, ()> for CemiLData<B> {
    type Error = ParseError;

    fn parse<BV: BufferView<B>>(buffer: &mut BV, _args: ()) -> Result<Self, Self::Error> {
        // Parse message code (byte 0)
        let msg_code_byte = buffer.take_byte_front().ok_or(ParseError::Format)?;
        let message_code = CemiMessageCode::from(msg_code_byte);

        // Parse additional info length (byte 1)
        let add_info_len = buffer.take_byte_front().ok_or(ParseError::Format)?;

        // Parse additional info (N bytes)
        let additional_info = if add_info_len > 0 {
            buffer.take_front(add_info_len as usize).ok_or(ParseError::Format)?
        } else {
            buffer.take_front(0).ok_or(ParseError::Format)?
        };

        // The remaining data is the KNX frame (control fields, addresses, TPCI/APCI, data)
        let data = buffer.take_rest_front();

        Ok(CemiLData { message_code, additional_info, data })
    }
}

// ============================================================================
// BUILDER
// ============================================================================

/// Builder for cEMI L_Data message
pub struct CemiLDataBuilder<'a> {
    pub message_code: CemiMessageCode,
    pub additional_info: &'a [u8],
    pub data: &'a [u8],
}

impl<'a> CemiLDataBuilder<'a> {
    /// Create a new cEMI L_Data builder with just message code and data
    pub fn new(message_code: CemiMessageCode, data: &'a [u8]) -> Self {
        Self { message_code, additional_info: &[], data }
    }

    /// Create a new cEMI L_Data builder with additional info
    pub fn with_additional_info(message_code: CemiMessageCode, additional_info: &'a [u8], data: &'a [u8]) -> Self {
        Self { message_code, additional_info, data }
    }
}

impl<'a> SerializablePacket for CemiLDataBuilder<'a> {
    fn bytes_len(&self) -> usize {
        2 + self.additional_info.len() + self.data.len() // msg_code + add_info_len + add_info + data
    }

    fn serialize<B: SplitByteSliceMut, BV: BufferViewMut<B>>(&self, bv: &mut BV) {
        // Write message code and additional info length as a 2-byte header
        let header = [self.message_code.into(), self.additional_info.len() as u8];
        let mut header_buf = bv.take_front(header.len()).expect("too few bytes for cEMI header");
        header_buf.deref_mut().copy_from_slice(&header);

        // Write additional info (if any)
        if !self.additional_info.is_empty() {
            let mut add_info_buf = bv.take_front(self.additional_info.len()).expect("too few bytes for add info");
            add_info_buf.deref_mut().copy_from_slice(self.additional_info);
        }

        // Write KNX frame data
        let mut data_buf = bv.take_front(self.data.len()).expect("too few bytes for data");
        data_buf.deref_mut().copy_from_slice(self.data);
    }
}

// ============================================================================
// CEMI LOCAL MANAGEMENT — WIRE FORMAT
// ============================================================================

/// Internal wire format types for cEMI Local Management frames.
mod raw {
    use super::*;

    /// cEMI Local Management header (7 bytes, fixed part).
    ///
    /// Used by M_PropRead.req/.con and M_PropWrite.req/.con frames.
    /// Any data bytes (write payload or read response) follow immediately
    /// after this header.
    #[derive(Copy, Clone, Debug, FromBytes, IntoBytes, Unaligned, KnownLayout, Immutable)]
    #[repr(C)]
    pub struct CemiLocalMgmtHeader {
        pub message_code: u8,
        pub object_type: U16,
        pub object_instance: u8,
        pub property_id: u8,
        /// Upper 4 bits = element count, lower 12 bits = start index.
        pub count_start_index: U16,
    }

    /// cEMI function property header (5 bytes): M_FuncPropCommand and
    /// M_FuncPropStateRead requests and their confirmation. Unlike
    /// M_PropRead/Write there is no count or start index.
    #[derive(Copy, Clone, Debug, FromBytes, IntoBytes, Unaligned, KnownLayout, Immutable)]
    #[repr(C)]
    pub struct CemiFuncPropHeader {
        pub message_code: u8,
        pub object_type: U16,
        pub object_instance: u8,
        pub property_id: u8,
    }
}

// ============================================================================
// CEMI LOCAL MANAGEMENT — PARSED TYPE
// ============================================================================

/// Parsed cEMI Local Management frame (M_PropRead/M_PropWrite).
///
/// The `data` field contains:
/// - For M_PropRead.req: empty (no data in the request)
/// - For M_PropRead.con: the property value bytes (on success) or empty (on error, count=0)
/// - For M_PropWrite.req: the bytes to write
/// - For M_PropWrite.con: echo of written data (on success) or empty (on error)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CemiLocalMgmt<B: SplitByteSlice = &'static [u8]> {
    pub message_code: CemiMessageCode,
    pub object_type: u16,
    pub object_instance: u8,
    pub property_id: u8,
    /// Number of elements (upper 4 bits of the count|start_index field).
    pub count: u16,
    /// Start index (lower 12 bits of the count|start_index field).
    pub start_index: u16,
    /// Trailing data bytes (write payload, read response, or empty).
    pub data: B,
}

impl<B: SplitByteSlice> CemiLocalMgmt<B> {
    /// Build a confirmation response for this request frame.
    ///
    /// Flips the message code from .req to .con and copies the addressing
    /// fields. The `count` and `start_index` are taken from `self` (the
    /// caller may override them for error responses where count=0).
    pub fn response_builder<'a>(&self, count: u16, start_index: u16, data: &'a [u8]) -> CemiLocalMgmtBuilder<'a> {
        let response_code = self.message_code.to_confirmation().unwrap_or(self.message_code);
        CemiLocalMgmtBuilder {
            message_code: response_code,
            object_type: self.object_type,
            object_instance: self.object_instance,
            property_id: self.property_id,
            count,
            start_index,
            data,
        }
    }
}

impl<B: SplitByteSlice> ParsablePacket<B, ()> for CemiLocalMgmt<B> {
    type Error = ParseError;

    fn parse<BV: BufferView<B>>(buffer: &mut BV, _args: ()) -> Result<Self, Self::Error> {
        let header = buffer.take_obj_front::<raw::CemiLocalMgmtHeader>().ok_or(ParseError::Format)?;

        let message_code = CemiMessageCode::from(header.message_code);
        let count_start = header.count_start_index.get();

        let data = buffer.take_rest_front();

        Ok(CemiLocalMgmt {
            message_code,
            object_type: header.object_type.get(),
            object_instance: header.object_instance,
            property_id: header.property_id,
            count: count_start >> 12,
            start_index: count_start & 0x0FFF,
            data,
        })
    }
}

// ============================================================================
// CEMI LOCAL MANAGEMENT — BUILDER
// ============================================================================

/// Builder for cEMI Local Management frames.
///
/// Serializes a 7-byte header followed by an optional data payload.
pub struct CemiLocalMgmtBuilder<'a> {
    pub message_code: CemiMessageCode,
    pub object_type: u16,
    pub object_instance: u8,
    pub property_id: u8,
    pub count: u16,
    pub start_index: u16,
    pub data: &'a [u8],
}

impl SerializablePacket for CemiLocalMgmtBuilder<'_> {
    fn bytes_len(&self) -> usize {
        mem::size_of::<raw::CemiLocalMgmtHeader>() + self.data.len()
    }

    fn serialize<B: SplitByteSliceMut, BV: BufferViewMut<B>>(&self, bv: &mut BV) {
        let count_start = ((self.count & 0x0F) << 12) | (self.start_index & 0x0FFF);
        let header = raw::CemiLocalMgmtHeader {
            message_code: self.message_code.into(),
            object_type: U16::from(self.object_type),
            object_instance: self.object_instance,
            property_id: self.property_id,
            count_start_index: U16::from(count_start),
        };
        bv.write_obj_front(&header).expect("too few bytes for cEMI Local Management header");

        if !self.data.is_empty() {
            let mut data_buf = bv.take_front(self.data.len()).expect("too few bytes for cEMI Local Management data");
            data_buf.deref_mut().copy_from_slice(self.data);
        }
    }
}

// ============================================================================
// CEMI LOCAL FUNCTION PROPERTIES
// ============================================================================

/// Parsed cEMI function property frame (03/06/03 §4.1.7.4).
///
/// `M_FuncPropCommand.req` and `M_FuncPropStateRead.req` carry the
/// function's input in `data`. Their confirmation, `M_FuncPropCommand.con`,
/// carries the return code followed by the function's output; a server
/// whose property is no function answers with neither, so an empty `data`
/// on a confirmation means "not a function property".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CemiFuncProp<B: SplitByteSlice = &'static [u8]> {
    pub message_code: CemiMessageCode,
    pub object_type: u16,
    pub object_instance: u8,
    pub property_id: u8,
    /// Input data of a request, or return code and output of a confirmation.
    pub data: B,
}

impl<B: SplitByteSlice> CemiFuncProp<B> {
    /// The return code of a confirmation, `None` when the server found no
    /// function property (or for a request).
    pub fn return_code(&self) -> Option<u8> {
        (self.message_code == CemiMessageCode::MFuncPropCommandCon).then(|| self.data.first().copied()).flatten()
    }

    /// The function's output after the return code of a confirmation.
    pub fn output(&self) -> &[u8] {
        match self.return_code() {
            Some(_) => &self.data[1..],
            None => &[],
        }
    }
}

impl<B: SplitByteSlice> ParsablePacket<B, ()> for CemiFuncProp<B> {
    type Error = ParseError;

    fn parse<BV: BufferView<B>>(buffer: &mut BV, _args: ()) -> Result<Self, Self::Error> {
        let header = buffer.take_obj_front::<raw::CemiFuncPropHeader>().ok_or(ParseError::Format)?;
        let data = buffer.take_rest_front();

        Ok(CemiFuncProp {
            message_code: CemiMessageCode::from(header.message_code),
            object_type: header.object_type.get(),
            object_instance: header.object_instance,
            property_id: header.property_id,
            data,
        })
    }
}

/// Builder for cEMI function property frames: a 5-octet header followed
/// by the input data (request) or the return code and output (confirmation).
pub struct CemiFuncPropBuilder<'a> {
    pub message_code: CemiMessageCode,
    pub object_type: u16,
    pub object_instance: u8,
    pub property_id: u8,
    pub data: &'a [u8],
}

impl SerializablePacket for CemiFuncPropBuilder<'_> {
    fn bytes_len(&self) -> usize {
        mem::size_of::<raw::CemiFuncPropHeader>() + self.data.len()
    }

    fn serialize<B: SplitByteSliceMut, BV: BufferViewMut<B>>(&self, bv: &mut BV) {
        let header = raw::CemiFuncPropHeader {
            message_code: self.message_code.into(),
            object_type: U16::from(self.object_type),
            object_instance: self.object_instance,
            property_id: self.property_id,
        };
        bv.write_obj_front(&header).expect("too few bytes for cEMI function property header");

        if !self.data.is_empty() {
            let mut data_buf = bv.take_front(self.data.len()).expect("too few bytes for cEMI function property data");
            data_buf.deref_mut().copy_from_slice(self.data);
        }
    }
}

// ============================================================================
// CEMI TRANSPORT LAYER — PARSED TYPE
// ============================================================================

/// Parsed cEMI Transport Layer frame (T_Data_Individual / T_Data_Connected).
///
/// These frames are used in cEMI Transport Layer mode (KNX spec 03/08/03 §2.6)
/// over Device Management connections. Unlike L_Data frames, they carry no
/// source/destination addresses — the addressing is implicit (the device
/// itself is always one endpoint). The frame contains only a TPDU after
/// 6 reserved zero bytes.
///
/// Wire format (spec 03/06/03 §4.1.6):
/// ```text
/// MC(1) | AddIL(1) | AddInfo(AddIL bytes) | Reserved(6 zeros) | L(1) | TPDU(L bytes)
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CemiTransport<B: SplitByteSlice = &'static [u8]> {
    pub message_code: CemiMessageCode,
    /// Additional info bytes (usually empty).
    pub additional_info: B,
    /// TPDU bytes (TPCI/APCI + data).
    pub tpdu: B,
}

/// Number of reserved zero bytes between additional info and TPDU length
/// in a cEMI Transport Layer frame.
const CEMI_TRANSPORT_RESERVED_LEN: usize = 6;

impl<B: SplitByteSlice> ParsablePacket<B, ()> for CemiTransport<B> {
    type Error = ParseError;

    fn parse<BV: BufferView<B>>(buffer: &mut BV, _args: ()) -> Result<Self, Self::Error> {
        // MC (1 byte)
        let mc_byte = buffer.take_byte_front().ok_or(ParseError::Format)?;
        let message_code = CemiMessageCode::from(mc_byte);

        // AddIL (1 byte)
        let add_info_len = buffer.take_byte_front().ok_or(ParseError::Format)? as usize;

        // Additional info (AddIL bytes)
        let additional_info = if add_info_len > 0 {
            buffer.take_front(add_info_len).ok_or(ParseError::Format)?
        } else {
            buffer.take_front(0).ok_or(ParseError::Format)?
        };

        // Skip 6 reserved bytes
        let _reserved = buffer.take_front(CEMI_TRANSPORT_RESERVED_LEN).ok_or(ParseError::Format)?;

        // L (1 byte): number of TPDU octets after the first one. Total
        // TPDU size = L + 1. This follows the same convention as the NPDU
        // length field in standard cEMI L_Data frames.
        let l_field = buffer.take_byte_front().ok_or(ParseError::Format)? as usize;
        let tpdu_len = l_field + 1;

        // TPDU (L+1 bytes)
        let tpdu = buffer.take_front(tpdu_len).ok_or(ParseError::Format)?;

        Ok(CemiTransport { message_code, additional_info, tpdu })
    }
}

// ============================================================================
// CEMI TRANSPORT LAYER — BUILDER
// ============================================================================

/// Builder for cEMI Transport Layer frames.
///
/// Serializes: MC(1) + AddIL(1, always 0) + Reserved(6 zeros) + L(1) + TPDU.
pub struct CemiTransportBuilder<'a> {
    pub message_code: CemiMessageCode,
    pub tpdu: &'a [u8],
}

impl SerializablePacket for CemiTransportBuilder<'_> {
    fn bytes_len(&self) -> usize {
        // MC(1) + AddIL(1) + Reserved(6) + L(1) + TPDU
        1 + 1 + CEMI_TRANSPORT_RESERVED_LEN + 1 + self.tpdu.len()
    }

    fn serialize<B: SplitByteSliceMut, BV: BufferViewMut<B>>(&self, bv: &mut BV) {
        // MC + AddIL(0)
        let header = [self.message_code.into(), 0u8];
        let mut header_buf = bv.take_front(2).expect("too few bytes for cEMI transport header");
        header_buf.deref_mut().copy_from_slice(&header);

        // 6 reserved zero bytes
        let mut reserved_buf = bv.take_front(CEMI_TRANSPORT_RESERVED_LEN).expect("too few bytes for reserved padding");
        reserved_buf.deref_mut().fill(0);

        // L (number of TPDU octets after the first — same convention as NPDU length)
        let len_byte = [self.tpdu.len().saturating_sub(1) as u8];
        let mut len_buf = bv.take_front(1).expect("too few bytes for TPDU length");
        len_buf.deref_mut().copy_from_slice(&len_byte);

        // TPDU
        if !self.tpdu.is_empty() {
            let mut tpdu_buf = bv.take_front(self.tpdu.len()).expect("too few bytes for TPDU data");
            tpdu_buf.deref_mut().copy_from_slice(self.tpdu);
        }
    }
}

// ============================================================================
// CEMI BUFFER WRAPPER
// ============================================================================

/// A buffer containing a cEMI frame
///
/// This wrapper provides typed access to cEMI frame contents without parsing
/// into a separate structure. It's used by the USB transport layer to send
/// and receive raw cEMI frames.
///
/// ## cEMI Frame Structure
///
/// ```text
/// Byte 0:      Message Code (0x11 = L_Data.req, 0x29 = L_Data.ind, 0x2e = L_Data.con, etc.)
/// Byte 1:      Additional Info Length (N)
/// Byte 2..2+N: Additional Info
/// Byte 2+N..:  Frame data (control fields, addresses, TPCI/APCI, data)
/// ```
#[derive(Debug)]
pub struct CemiBuffer<B> {
    inner: B,
}

impl<B: MessageBuffer> CemiBuffer<B> {
    /// Create a new CemiBuffer wrapping an existing buffer
    ///
    /// The buffer should already contain valid cEMI data.
    pub fn new(inner: B) -> Self {
        Self { inner }
    }

    /// Create a CemiBuffer by building a cEMI frame from components
    pub fn build(mut inner: B, message_code: CemiMessageCode, additional_info: &[u8], frame_data: &[u8]) -> Self {
        let total_len = 2 + additional_info.len() + frame_data.len();
        inner.resize(total_len, 0);

        inner[0] = message_code.into();
        inner[1] = additional_info.len() as u8;

        if !additional_info.is_empty() {
            inner[2..2 + additional_info.len()].copy_from_slice(additional_info);
        }

        let frame_start = 2 + additional_info.len();
        inner[frame_start..frame_start + frame_data.len()].copy_from_slice(frame_data);

        Self { inner }
    }

    /// Get the message code
    pub fn message_code(&self) -> CemiMessageCode {
        if self.inner.len() > 0 { CemiMessageCode::from(self.inner[0]) } else { CemiMessageCode::Other(0) }
    }

    /// Get the additional info length
    pub fn additional_info_len(&self) -> usize {
        if self.inner.len() > 1 { self.inner[1] as usize } else { 0 }
    }

    /// Get the additional info bytes
    pub fn additional_info(&self) -> &[u8] {
        let add_len = self.additional_info_len();
        if self.inner.len() >= 2 + add_len { &self.inner[2..2 + add_len] } else { &[] }
    }

    /// Get the frame data (everything after message code and additional info)
    ///
    /// This is the KNX frame starting from the control fields.
    pub fn frame_data(&self) -> &[u8] {
        let add_len = self.additional_info_len();
        let start = 2 + add_len;

        if self.inner.len() > start { &self.inner[start..] } else { &[] }
    }

    /// Get the frame data mutably
    pub fn frame_data_mut(&mut self) -> &mut [u8] {
        let add_len = self.additional_info_len();
        let start = 2 + add_len;

        if self.inner.len() > start { &mut self.inner[start..] } else { &mut [] }
    }

    /// Get the raw cEMI frame bytes
    pub fn as_bytes(&self) -> &[u8] {
        &self.inner[..]
    }

    /// Get the raw cEMI frame bytes mutably
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        &mut self.inner[..]
    }

    /// Get the total length of the cEMI frame
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Check if the buffer is empty
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Unwrap and return the inner buffer
    pub fn into_inner(self) -> B {
        self.inner
    }

    /// Get a reference to the inner buffer
    pub fn inner(&self) -> &B {
        &self.inner
    }

    /// Get a mutable reference to the inner buffer
    pub fn inner_mut(&mut self) -> &mut B {
        &mut self.inner
    }

    /// Check if this is an L_Data.req message
    pub fn is_l_data_req(&self) -> bool {
        matches!(self.message_code(), CemiMessageCode::LDataReq)
    }

    /// Check if this is an L_Data.ind message
    pub fn is_l_data_ind(&self) -> bool {
        matches!(self.message_code(), CemiMessageCode::LDataInd)
    }

    /// Check if this is an L_Data.con message
    pub fn is_l_data_con(&self) -> bool {
        matches!(self.message_code(), CemiMessageCode::LDataCon)
    }

    /// Check if this is a cEMI Transport Layer message (T_Data_Individual/T_Data_Connected)
    pub fn is_transport_layer(&self) -> bool {
        self.message_code().is_transport_layer()
    }

    /// Check if this is a local device management message (M_PropRead/Write,
    /// M_FuncPropCommand/StateRead, M_Reset)
    pub fn is_device_management(&self) -> bool {
        matches!(
            self.message_code(),
            CemiMessageCode::MPropReadReq
                | CemiMessageCode::MPropReadCon
                | CemiMessageCode::MPropWriteReq
                | CemiMessageCode::MPropWriteCon
                | CemiMessageCode::MFuncPropCommandReq
                | CemiMessageCode::MFuncPropStateReadReq
                | CemiMessageCode::MFuncPropCommandCon
                | CemiMessageCode::MResetReq
                | CemiMessageCode::MResetInd
        )
    }
}

impl<B: MessageBuffer + Clone> Clone for CemiBuffer<B> {
    fn clone(&self) -> Self {
        Self { inner: self.inner.clone() }
    }
}

// ============================================================================
// CONVERSION FUNCTIONS
// ============================================================================

/// Convert cEMI L_Data frame to internal KNX message format
///
/// cEMI format:
/// - Message Code (1 byte)
/// - Additional Info Length (1 byte)
/// - Additional Info (N bytes)
/// - Control Field 1 (bits: FT, Reserved, R, SB, PR, PR, Confirm/Error, ACK)
/// - Control Field 2 (bits: AT, HC, HC, HC, EFF, EFF, EFF, EFF)
/// - Source Address (2 bytes)
/// - Destination Address (2 bytes)
/// - Length (1 byte): TPDU octets following the TPCI octet
/// - TPCI/APCI + Data
///
/// Internal KNX format:
/// - CTRL Field (bits: FT, -, R, SB, PR, PR, A, C) - single byte
/// - Source Address (2 bytes)
/// - Destination Address (2 bytes)
/// - AT/HC/EFF (1 byte)
/// - TPCI/APCI + Data
///
/// # Errors
///
/// Returns [`ParseError::Format`] unless the buffer holds a complete L_Data
/// frame: an L_Data message code, additional-information records that fit
/// their announced length, the TPCI octet, and a length octet that accounts
/// for exactly the remaining octets. The buffer arrives from the network, so
/// a truncated or padded frame is rejected rather than repaired, and never
/// passed on with its cEMI bytes relabelled as internal.
pub fn cemi_to_knx_message<B: MessageBuffer>(msg: B) -> Result<B, ParseError> {
    let data_start = cemi_data_start(&msg)?;
    Ok(convert_cemi(msg, data_start))
}

fn cemi_data_start(msg: &[u8]) -> Result<usize, ParseError> {
    if msg.len() < 2 || !matches!(msg[0], 0x11 | 0x29 | 0x2e) {
        return Err(ParseError::Format);
    }

    let data_start = 2 + usize::from(msg[1]);
    if msg.len() < data_start + 8 {
        return Err(ParseError::Format);
    }

    let mut offset = 2;

    while offset < data_start {
        if offset + 2 > data_start {
            return Err(ParseError::Format);
        }

        offset += 2 + usize::from(msg[offset + 1]);

        if offset > data_start {
            return Err(ParseError::Format);
        }
    }

    if msg.len() != data_start + 8 + usize::from(msg[data_start + 6]) {
        return Err(ParseError::Format);
    }

    Ok(data_start)
}

fn convert_cemi<B: MessageBuffer>(mut msg: B, data_start: usize) -> B {
    let len = msg.len();
    let ctrl1 = msg[data_start];
    let ctrl2 = msg[data_start + 1];

    // Merge control fields:
    // Keep FT(7), R(5), SB(4), PR(3-2), A(1), C(0) from ctrl1
    // Bit 6 is unused in internal format
    let ctrl = ctrl1 & 0xBF; // Clear bit 6 (reserved in cEMI)

    // cEMI has a separate length octet. Keep EFF as well as AT/HC so the
    // recipient can authenticate it or reject an unsupported frame format.
    let npdu = ctrl2;

    // Shift data in place to remove cEMI header and merge control fields
    // We need to remove: msg_code(1) + add_info_len(1) + add_info(N) + one ctrl field(1) + npdu_len(1)
    // That's data_start + 1 (for ctrl2) + 1 (for npdu_len after dest addr)

    msg[0] = ctrl; // CTRL field

    // Copy source address (from data_start+2 to position 1-2)
    msg[1] = msg[data_start + 2];
    msg[2] = msg[data_start + 3];

    // Copy destination address (from data_start+4 to position 3-4)
    msg[3] = msg[data_start + 4];
    msg[4] = msg[data_start + 5];

    msg[5] = npdu; // NPDU field

    // Copy TPCI/APCI + data (skip npdu_len byte at data_start+6, start from data_start+7)
    let tpci_start = data_start + 7;
    for i in 0..(len - tpci_start) {
        msg[6 + i] = msg[tpci_start + i];
    }

    // New length: CTRL(1) + SrcAddr(2) + DstAddr(2) + NPDU(1) + TPCI/APCI/Data
    let new_len = len - data_start - 1; // Remove everything up to ctrl2 and the npdu_len byte
    msg.set_len(new_len);

    msg
}

/// Convert internal KNX message to cEMI format in-place at a specified offset.
///
/// The KNX message data should already be present at `buffer[offset..]`.
/// The buffer must have room for expansion (3 extra bytes for cEMI header + ctrl2).
///
/// # KNX to cEMI Transformation
///
/// KNX format (at `offset`):
/// ```text
///   [ctrl1][src_hi][src_lo][dst_hi][dst_lo][npdu][tpci/apci...]
/// ```
///
/// cEMI format (after conversion, at `offset`):
/// ```text
///   [msg_code][add_info_len=0][ctrl1][ctrl2][src_hi][src_lo][dst_hi][dst_lo][npdu_len][tpci/apci...]
/// ```
///
/// # Arguments
/// * `buffer` - The buffer containing KNX data at `offset` with room for expansion
/// * `offset` - Starting offset where the cEMI frame should begin (use 0 for no offset)
/// * `knx_len` - Length of the KNX message data
/// * `message_code` - The cEMI message code (L_Data.req, L_Data.ind, etc.)
///
/// # Returns
/// The final length of the cEMI frame (original knx_len + 3)
pub fn knx_to_cemi_message(buffer: &mut [u8], offset: usize, knx_len: usize, message_code: CemiMessageCode) -> usize {
    // Slice callers provide tail capacity; buffer wrappers can instead expose
    // headroom. Both place the original message three bytes after the new start.
    let frame = &mut buffer[offset..offset + knx_len + 3];
    frame.copy_within(..knx_len, 3);
    write_cemi_header(frame, knx_len, message_code.into());
    knx_len + 3
}

/// Finish a cEMI frame with the original KNX message already at byte 3.
///
/// Addresses and TPDU are in their final positions. Only the header changes,
/// so a caller that grew into headroom need not move the payload. The raw
/// message code preserves the typed wrapper's service, including TL services.
pub(crate) fn write_cemi_header(frame: &mut [u8], knx_len: usize, message_code: u8) {
    let ctrl1 = frame[3];
    let ctrl2 = frame[8];
    frame[0] = message_code;
    frame[1] = 0; // No additional information.
    frame[2] = ctrl1;
    frame[3] = ctrl2; // Preserve AT/HC/EFF.
    frame[8] = (knx_len - 7) as u8; // TPDU length minus one.
}

// ============================================================================
// TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn additional_information_ends_before_a_piece_that_does_not_fit() {
        // Status and timestamp, as in the example of 03/06/03 §4.1.5.8.1.
        let mut infos = AdditionalInfoIter::new(&[0x03, 1, 0x0A, 0x04, 2, 0x12, 0x34]);
        assert_eq!(
            infos.next(),
            Some(AdditionalInfo { info_type: AdditionalInfoType::BusmonitorStatus, data: &[0x0A] })
        );
        assert_eq!(
            infos.next(),
            Some(AdditionalInfo { info_type: AdditionalInfoType::RelativeTimestamp, data: &[0x12, 0x34] })
        );
        assert_eq!(infos.next(), None);
        assert!(infos.rest().is_empty());

        let mut cut_off = AdditionalInfoIter::new(&[0x03, 1, 0x0A, 0x04, 2, 0x12]);
        assert_eq!(cut_off.by_ref().count(), 1);
        assert_eq!(cut_off.rest(), &[0x04, 2, 0x12]);
    }

    #[test]
    fn busmonitor_status_bits() {
        let status = BusmonitorStatus::from(0b1010_1101);
        assert!(status.frame_error && !status.bit_error && status.parity_error && !status.overflow && status.lost);
        assert_eq!(status.sequence_number, 5);
    }

    #[test]
    fn rf_medium_information_needs_all_octets() {
        let info = RfMediumInfo::parse(&[0b1011_0110, 1, 2, 3, 4, 5, 6, 7]).expect("eight octets");
        assert!(info.route_last && info.battery_ok && !info.unidirectional);
        assert_eq!(info.received_strength, RfSignalStrength::Strong);
        assert_eq!(info.retransmitter_strength, RfSignalStrength::Weak);
        assert_eq!((info.serial_or_domain, info.frame_number), ([1, 2, 3, 4, 5, 6], 7));

        assert_eq!(RfMediumInfo::parse(&[0; 7]), None);
    }

    #[test]
    fn test_cemi_ldata_parse() {
        // Example cEMI frame: L_Data.ind from 1.1.1 to 1/0/1 with data 0x01
        let cemi_data = [
            0x29, // Message code: L_Data.ind
            0x00, // Additional info length
            0xbc, // Control field 1
            0xe0, // Control field 2
            0x11, 0x01, // Source: 1.1.1
            0x08, 0x01, // Destination: 1/0/1
            0x01, // Length
            0x00, 0x81, // TPCI/APCI + data
        ];

        let mut buffer = &cemi_data[..];
        let parsed = buffer.parse::<CemiLData<_>>().unwrap();

        assert_eq!(parsed.message_code, CemiMessageCode::LDataInd);
        assert_eq!(parsed.additional_info().len(), 0);
        assert_eq!(parsed.data(), &[0xbc, 0xe0, 0x11, 0x01, 0x08, 0x01, 0x01, 0x00, 0x81]);
    }

    #[test]
    fn test_cemi_ldata_parse_with_additional_info() {
        // cEMI frame with 2 bytes of additional info
        let cemi_data = [
            0x11, // Message code: L_Data.req
            0x02, // Additional info length
            0xAA, 0xBB, // Additional info
            0xbc, // Control field 1
            0xe0, // Control field 2
            0x11, 0x01, // Source: 1.1.1
            0x08, 0x01, // Destination: 1/0/1
            0x01, // Length
            0x00, 0x81, // TPCI/APCI + data
        ];

        let mut buffer = &cemi_data[..];
        let parsed = buffer.parse::<CemiLData<_>>().unwrap();

        assert_eq!(parsed.message_code, CemiMessageCode::LDataReq);
        assert_eq!(parsed.additional_info(), &[0xAA, 0xBB]);
        assert_eq!(parsed.data(), &[0xbc, 0xe0, 0x11, 0x01, 0x08, 0x01, 0x01, 0x00, 0x81]);
    }

    #[test]
    fn test_cemi_ldata_serialize() {
        let knx_data = [0xbc, 0xe0, 0x11, 0x01, 0x08, 0x01, 0x01, 0x00, 0x81];
        let builder = CemiLDataBuilder::new(CemiMessageCode::LDataInd, &knx_data);

        let mut buffer = [0u8; 32];
        let mut cursor = &mut buffer[..];
        let (written, _remaining) = cursor.serialize(&builder);

        let expected = [
            0x29, // Message code
            0x00, // Additional info length
            0xbc, 0xe0, 0x11, 0x01, 0x08, 0x01, 0x01, 0x00, 0x81, // KNX data
        ];

        assert_eq!(written, &expected[..]);
    }

    #[test]
    fn test_cemi_ldata_serialize_with_additional_info() {
        let add_info = [0xAA, 0xBB];
        let knx_data = [0xbc, 0xe0, 0x11, 0x01, 0x08, 0x01, 0x01, 0x00, 0x81];
        let builder = CemiLDataBuilder::with_additional_info(CemiMessageCode::LDataReq, &add_info, &knx_data);

        let mut buffer = [0u8; 32];
        let mut cursor = &mut buffer[..];
        let (written, _remaining) = cursor.serialize(&builder);

        let expected = [
            0x11, // Message code
            0x02, // Additional info length
            0xAA, 0xBB, // Additional info
            0xbc, 0xe0, 0x11, 0x01, 0x08, 0x01, 0x01, 0x00, 0x81, // KNX data
        ];

        assert_eq!(written, &expected[..]);
    }

    #[test]
    fn test_cemi_round_trip() {
        let original_data = [0x29, 0x00, 0xbc, 0xe0, 0x11, 0x01, 0x08, 0x01, 0x01, 0x00, 0x81];

        // Parse
        let mut parse_buffer = &original_data[..];
        let parsed = parse_buffer.parse::<CemiLData<_>>().unwrap();

        // Serialize
        let builder = CemiLDataBuilder::new(parsed.message_code, parsed.data());
        let mut buffer = [0u8; 32];
        let mut cursor = &mut buffer[..];
        let (written, _) = cursor.serialize(&builder);

        assert_eq!(written, &original_data[..]);
    }

    #[test]
    fn test_message_code_conversion() {
        assert_eq!(CemiMessageCode::LDataReq.to_service_type(), ServiceType::L_Data_Req);
        assert_eq!(CemiMessageCode::LDataInd.to_service_type(), ServiceType::L_Data_Ind);
        assert_eq!(CemiMessageCode::LDataCon.to_service_type(), ServiceType::L_Data_Con);

        assert_eq!(CemiMessageCode::from_service_type(ServiceType::L_Data_Req), CemiMessageCode::LDataReq);
        assert_eq!(CemiMessageCode::from_service_type(ServiceType::L_Data_Ind), CemiMessageCode::LDataInd);
        assert_eq!(CemiMessageCode::from_service_type(ServiceType::L_Data_Con), CemiMessageCode::LDataCon);
    }

    use core::ops::{Deref, DerefMut};

    #[derive(Debug)]
    struct TestBuffer {
        data: Vec<u8>,
    }

    impl TestBuffer {
        fn new(data: &[u8]) -> Self {
            Self { data: data.to_vec() }
        }
    }

    impl MessageBuffer for TestBuffer {
        fn len(&self) -> usize {
            self.data.len()
        }

        fn set_len(&mut self, len: usize) {
            // Unlike a fixed-size buffer, `Vec` must initialize newly exposed
            // bytes before safe code may hand them to the encoder.
            self.data.resize(len, 0);
        }

        fn capacity(&self) -> usize {
            self.data.capacity()
        }

        fn headroom(&self) -> usize {
            0 // Vec-based buffer has no headroom
        }

        fn grow_front(&mut self, count: usize) {
            // For Vec, we need to insert at the front
            self.data.splice(0..0, core::iter::repeat_n(0, count));
        }

        fn shrink_front(&mut self, count: usize) {
            self.data.drain(0..count);
        }

        fn spare_capacity_mut(&mut self) -> &mut [u8] {
            // Vec grows dynamically, so we reserve some space
            let len = self.data.len();
            self.data.reserve(64);
            let cap = self.data.capacity();
            // This is unsafe but okay for tests - return slice of reserved capacity
            unsafe { core::slice::from_raw_parts_mut(self.data.as_mut_ptr().add(len), cap - len) }
        }

        fn resize(&mut self, new_len: usize, fill_value: u8) {
            self.data.resize(new_len, fill_value)
        }
    }

    impl Deref for TestBuffer {
        type Target = [u8];

        fn deref(&self) -> &Self::Target {
            &self.data
        }
    }

    impl DerefMut for TestBuffer {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.data
        }
    }

    #[test]
    fn test_cemi_to_knx_conversion() {
        // cEMI frame: L_Data.ind from 1.1.1 to 1/0/1 with data 0x01
        // cEMI data portion:
        // - Message code: 0x29
        // - Additional info length: 0x00
        // - Control Field 1: 0xbc (FT=1, R=0, SB=1, PR=3, A=0, C=0)
        // - Control Field 2: 0xe0 (AT=1 group, HC=7, Length=0)
        // - Source: 0x11 0x01 (1.1.1)
        // - Dest: 0x08 0x01 (1/0/1)
        // - NPDU Length: 0x01
        // - TPCI/APCI + data: 0x00 0x81
        let cemi_data = [
            0x29, // Message code: L_Data.ind
            0x00, // Additional info length
            0xbc, 0xe0, // Control Field 1 and 2
            0x11, 0x01, // Source: 1.1.1
            0x08, 0x01, // Destination: 1/0/1
            0x01, // NPDU length
            0x00, 0x81, // TPCI/APCI + data
        ];

        // Convert to internal KNX format
        let buffer = TestBuffer::new(&cemi_data);
        let result = cemi_to_knx_message(buffer).expect("complete L_Data frame");

        println!("cemi_to_knx result: {:x?}", result);

        // Expected internal KNX format:
        // - CTRL: 0xbc (FT=1, R=0, SB=1, PR=3, A=0, C=0) - same as ctrl1
        // - Source: 0x11 0x01
        // - Dest: 0x08 0x01
        // - NPDU: 0xe0 (AT=1, HC=7, EFF=0)
        // - TPCI/APCI + data: 0x00 0x81
        assert_eq!(result.len(), 8);
        assert_eq!(result[0], 0xbc); // CTRL
        assert_eq!(result[1], 0x11); // Source high
        assert_eq!(result[2], 0x01); // Source low
        assert_eq!(result[3], 0x08); // Dest high
        assert_eq!(result[4], 0x01); // Dest low
        assert_eq!(result[5], 0xe0); // NPDU (AT|HC, no length)
        assert_eq!(result[6], 0x00); // TPCI/APCI
        assert_eq!(result[7], 0x81); // Data
    }

    #[test]
    fn both_cemi_decoders_preserve_extended_frame_format() {
        use crate::messages::knx::KnxMessageBuffer;

        for address_type in [0, 0x80] {
            for eff in 0..16 {
                let npdu = address_type | 0x60 | eff;
                // Include additional information to exercise the actual
                // control-field position rather than a fixed byte offset.
                let cemi = [0x29, 0x03, 0x01, 0x01, 0x00, 0x3C, npdu, 0x11, 0x01, 0x08, 0x01, 1, 0, 0x81];
                let expected = [0x3C, 0x11, 0x01, 0x08, 0x01, npdu, 0, 0x81];
                let decoded = cemi_to_knx_message(TestBuffer::new(&cemi)).expect("complete L_Data frame");
                assert_eq!(&decoded[..], &expected);
                let typed =
                    KnxMessageBuffer::from_cemi(TestBuffer::new(&cemi)).try_into_internal().expect("complete frame");
                assert_eq!(&typed.buf()[..], &expected);
            }
        }
    }

    #[test]
    fn cemi_decoders_reject_incomplete_or_padded_frames() {
        use crate::messages::knx::KnxMessageBuffer;

        // Header, additional info, ctrl1, ctrl2, source, destination and a
        // length octet announcing one octet after the TPCI.
        let valid = [0x29, 0x00, 0xBC, 0xE0, 0x11, 0x01, 0x08, 0x01, 0x01, 0x00, 0x81];
        assert!(cemi_to_knx_message(TestBuffer::new(&valid)).is_ok());

        let rejected: [&[u8]; 9] = [
            // Empty and message-code-only buffers used to panic.
            &[],
            &[0x29],
            // Header without any L_Data fields.
            &[0x29, 0x00],
            // Additional info length pointing past the end of the buffer.
            &[0x29, 0x10, 0xBC, 0xE0, 0x11, 0x01, 0x08, 0x01, 0x01, 0x00, 0x81],
            // Addresses and length octet present, but no TPCI.
            &[0x29, 0x00, 0xBC, 0xE0, 0x11, 0x01, 0x08, 0x01, 0x00],
            // Length octet announces more TPDU octets than were received.
            &[0x29, 0x00, 0xBC, 0xE0, 0x11, 0x01, 0x08, 0x01, 0x02, 0x00, 0x81],
            // A frame short of its length octet used to come back unchanged.
            &[0x29, 0x00, 0xBC, 0xE0, 0x11, 0x01, 0x08, 0x01],
            // Trailing octets beyond the announced length.
            &[0x29, 0x00, 0xBC, 0xE0, 0x11, 0x01, 0x08, 0x01, 0x01, 0x00, 0x81, 0xFF],
            // The additional information shifts every field: the same bytes
            // as `valid` with a nonzero length are no longer complete.
            &[0x29, 0x02, 0xBC, 0xE0, 0x11, 0x01, 0x08, 0x01, 0x01, 0x00, 0x81],
        ];
        for cemi in rejected {
            assert_eq!(cemi_to_knx_message(TestBuffer::new(cemi)).err(), Some(ParseError::Format), "{cemi:02X?}");
            assert!(
                KnxMessageBuffer::from_cemi(TestBuffer::new(cemi)).try_into_internal().is_err(),
                "typed decoder accepted {cemi:02X?}"
            );
        }
    }

    #[test]
    fn typed_cemi_conversion_preserves_layer_metadata() {
        use crate::AccessSource;
        use crate::messages::knx::{KnxMessageBuffer, RequiredSecurity};

        for code in [CemiMessageCode::LDataReq, CemiMessageCode::LDataInd, CemiMessageCode::LDataCon] {
            for add_info in [&[][..], &[0x01, 0x01, 0x00][..]] {
                // Distinct address and payload octets expose overlapping
                // header-copy mistakes when additional information is absent.
                let mut cemi = vec![code.into(), add_info.len() as u8];
                cemi.extend_from_slice(add_info);
                cemi.extend_from_slice(&[0x3F, 0x52, 0x12, 0x34, 0x56, 0x78, 2, 0x43, 0xD5, 0xAB]);
                let expected = [0x3F, 0x12, 0x34, 0x56, 0x78, 0x52, 0x43, 0xD5, 0xAB];
                let raw = cemi_to_knx_message(TestBuffer::new(&cemi)).expect("complete L_Data frame");
                assert_eq!(&raw[..], &expected);

                let mut typed = KnxMessageBuffer::from_cemi(TestBuffer::new(&cemi));
                assert_eq!(typed.service_type(), code.to_service_type());
                // Metadata can differ from the original wire service. Calling
                // a constructor on the converted bytes would lose these tags.
                typed.set_service_type(ServiceType::T_Data_Ind);
                typed.set_access_source(AccessSource::Connection(3));
                typed.set_outgoing_tl_seq(7);
                typed.set_required_security(RequiredSecurity::AuthConf);
                typed.set_tool_access_required(true);
                let internal = typed.try_into_internal().expect("complete L_Data frame");

                assert_eq!(&internal.buf()[..], &expected);
                assert_eq!(internal.service_type(), ServiceType::T_Data_Ind);
                assert_eq!(internal.access_source(), AccessSource::Connection(3));
                assert_eq!(internal.outgoing_tl_seq(), Some(7));
                assert_eq!(internal.required_security(), RequiredSecurity::AuthConf);
                assert!(internal.tool_access_required());

                let encoded = internal.into_cemi();
                assert_eq!(&encoded.buf()[..], &[0x89, 0, 0x3F, 0x52, 0x12, 0x34, 0x56, 0x78, 2, 0x43, 0xD5, 0xAB]);
                assert_eq!(encoded.service_type(), ServiceType::T_Data_Ind);
                assert_eq!(encoded.access_source(), AccessSource::Connection(3));
                assert_eq!(encoded.outgoing_tl_seq(), Some(7));
                assert_eq!(encoded.required_security(), RequiredSecurity::AuthConf);
                assert!(encoded.tool_access_required());
            }
        }
    }

    #[test]
    fn cemi_encoding_respects_offsets_lengths_and_frame_boundaries() {
        for code in [CemiMessageCode::LDataReq, CemiMessageCode::LDataInd, CemiMessageCode::LDataCon] {
            for offset in [0, 1, 7] {
                for payload_len in [1, 2, 16, 256] {
                    let payload: Vec<u8> = (0..payload_len).map(|i| i as u8).collect();
                    let mut plain = vec![0xBC, 0x12, 0x34, 0x56, 0x78, 0xEF];
                    plain.extend_from_slice(&payload);
                    let mut buffer = vec![0xA5; offset + plain.len() + 3 + 4];
                    buffer[offset..offset + plain.len()].copy_from_slice(&plain);

                    let len = knx_to_cemi_message(&mut buffer, offset, plain.len(), code);
                    let mut expected =
                        vec![code.into(), 0, 0xBC, 0xEF, 0x12, 0x34, 0x56, 0x78, (payload_len - 1) as u8];
                    expected.extend_from_slice(&payload);
                    assert_eq!(&buffer[offset..offset + len], &expected);
                    assert!(buffer[..offset].iter().all(|&byte| byte == 0xA5));
                    assert!(buffer[offset + len..].iter().all(|&byte| byte == 0xA5));
                }
            }
        }
    }

    #[test]
    fn checked_cemi_rejects_malformed_envelopes() {
        let transport = [0x29, 0, 0xB0, 0x60, 0x11, 1, 0x11, 2, 0, 0x80];
        for length in 0..transport.len() {
            assert!(cemi_to_knx_message(TestBuffer::new(&transport[..length])).is_err());
        }
        let result = cemi_to_knx_message(TestBuffer::new(&transport)).expect("transport-only L_Data");
        assert_eq!(result.len(), 7);

        let mut additional = [0x29, 3, 1, 1, 0xAA, 0xB0, 0x60, 0x11, 1, 0x11, 2, 0, 0x80];
        assert!(cemi_to_knx_message(TestBuffer::new(&additional)).is_ok());
        additional[3] = 2;
        assert!(cemi_to_knx_message(TestBuffer::new(&additional)).is_err());
        additional[1] = 255;
        assert!(cemi_to_knx_message(TestBuffer::new(&additional)).is_err());
    }

    #[test]
    fn test_knx_to_cemi_conversion() {
        // Internal KNX message: from 1.1.1 to 1/0/1 with data 0x01
        // - CTRL: 0xbc
        // - Source: 0x11 0x01 (1.1.1)
        // - Dest: 0x08 0x01 (1/0/1)
        // - NPDU: 0xe0 (AT=1 group, HC=7, EFF=0)
        // - TPCI/APCI + data: 0x00 0x81
        let knx_data = [0xbc, 0x11, 0x01, 0x08, 0x01, 0xe0, 0x00, 0x81];
        let knx_len = knx_data.len();

        // Create buffer with room for expansion (3 extra bytes)
        let mut buffer = [0u8; 11];
        buffer[..knx_len].copy_from_slice(&knx_data);

        // Convert to cEMI in-place
        let cemi_len = knx_to_cemi_message(&mut buffer, 0, knx_len, CemiMessageCode::LDataInd);

        println!("{:x?}", &buffer[..cemi_len]);

        // Expected cEMI format:
        // - Message code: 0x29
        // - Add info len: 0x00
        // - Control Field 1: 0xbc (same as CTRL)
        // - Control Field 2: 0xe0 | (len-5)&0x0F = 0xe0 | (7-5)&0x0F = 0xe0 | 0x02 = 0xe2
        // - Source: 0x11 0x01
        // - Dest: 0x08 0x01
        // - NPDU Length: 0x02 (TPCI/APCI + data)
        // - TPCI/APCI + data: 0x00 0x81
        assert_eq!(cemi_len, 11);
        assert_eq!(buffer[0], 0x29); // Message code
        assert_eq!(buffer[1], 0x00); // Add info len
        assert_eq!(buffer[2], 0xbc); // Control Field 1
        assert_eq!(buffer[3], 0xe0); // Control Field 2 (AT|HC + length)
        assert_eq!(buffer[4], 0x11); // Source high
        assert_eq!(buffer[5], 0x01); // Source low
        assert_eq!(buffer[6], 0x08); // Dest high
        assert_eq!(buffer[7], 0x01); // Dest low
        assert_eq!(buffer[8], 0x01); // NPDU length
        assert_eq!(buffer[9], 0x00); // TPCI/APCI
        assert_eq!(buffer[10], 0x81); // Data
    }

    // ========================================================================
    // cEMI Local Management tests
    // ========================================================================

    #[test]
    fn test_local_mgmt_parse_prop_read_req() {
        // M_PropRead.req: object type 0x0000, instance 1, property 0x33,
        // count=1, start_index=1
        let frame = [
            0xFC, // M_PropRead.req
            0x00, 0x00, // Object Type
            0x01, // Object Instance
            0x33, // Property ID
            0x10, 0x01, // count=1 (0x1 << 12) | start_index=1
        ];

        let mut buf = &frame[..];
        let parsed = buf.parse::<CemiLocalMgmt<_>>().unwrap();

        assert_eq!(parsed.message_code, CemiMessageCode::MPropReadReq);
        assert_eq!(parsed.object_type, 0x0000);
        assert_eq!(parsed.object_instance, 1);
        assert_eq!(parsed.property_id, 0x33);
        assert_eq!(parsed.count, 1);
        assert_eq!(parsed.start_index, 1);
        assert!(parsed.data.is_empty());
    }

    #[test]
    fn test_local_mgmt_parse_prop_write_req() {
        // M_PropWrite.req with 4 bytes of write data
        let frame = [
            0xF6, // M_PropWrite.req
            0x00, 0x00, // Object Type
            0x01, // Object Instance
            0x0F, // Property ID
            0x10, 0x01, // count=1, start_index=1
            0xDE, 0xAD, 0xBE, 0xEF, // Write data
        ];

        let mut buf = &frame[..];
        let parsed = buf.parse::<CemiLocalMgmt<_>>().unwrap();

        assert_eq!(parsed.message_code, CemiMessageCode::MPropWriteReq);
        assert_eq!(parsed.property_id, 0x0F);
        assert_eq!(parsed.count, 1);
        assert_eq!(parsed.start_index, 1);
        assert_eq!(parsed.data, &[0xDE, 0xAD, 0xBE, 0xEF]);
    }

    #[test]
    fn test_local_mgmt_builder_serialize() {
        let builder = CemiLocalMgmtBuilder {
            message_code: CemiMessageCode::MPropReadCon,
            object_type: 0x0000,
            object_instance: 1,
            property_id: 0x33,
            count: 1,
            start_index: 1,
            data: &[0x42, 0x43],
        };

        let mut buffer = [0u8; 32];
        let mut cursor = &mut buffer[..];
        let (written, _) = cursor.serialize(&builder);

        let expected = [
            0xFB, // M_PropRead.con
            0x00, 0x00, // Object Type
            0x01, // Object Instance
            0x33, // Property ID
            0x10, 0x01, // count=1, start_index=1
            0x42, 0x43, // Data
        ];
        assert_eq!(written, &expected);
    }

    #[test]
    fn function_property_frames_round_trip_and_name_their_confirmation() {
        // M_FuncPropCommand.req on the device object, PID 0x99, input 01 02.
        let request = [0xF8, 0x00, 0x00, 0x01, 0x99, 0x01, 0x02];
        let mut bytes = &request[..];
        let parsed = bytes.parse::<CemiFuncProp<_>>().unwrap();
        assert_eq!(parsed.message_code, CemiMessageCode::MFuncPropCommandReq);
        assert_eq!((parsed.object_type, parsed.object_instance, parsed.property_id), (0, 1, 0x99));
        assert_eq!(parsed.data, &[0x01, 0x02]);
        assert_eq!(parsed.return_code(), None, "a request has no return code");
        assert_eq!(parsed.message_code.to_confirmation(), Some(CemiMessageCode::MFuncPropCommandCon));
        assert_eq!(
            CemiMessageCode::MFuncPropStateReadReq.to_confirmation(),
            Some(CemiMessageCode::MFuncPropCommandCon),
            "both requests share one confirmation code"
        );

        let builder = CemiFuncPropBuilder {
            message_code: parsed.message_code,
            object_type: parsed.object_type,
            object_instance: parsed.object_instance,
            property_id: parsed.property_id,
            data: parsed.data,
        };
        let mut buffer = [0u8; 16];
        let mut cursor = &mut buffer[..];
        let (written, _) = cursor.serialize(&builder);

        assert_eq!(written, &request);

        // A confirmation: return code 0, output AB.
        let confirmation = [0xFA, 0x00, 0x00, 0x01, 0x99, 0x00, 0xAB];
        let mut bytes = &confirmation[..];
        let parsed = bytes.parse::<CemiFuncProp<_>>().unwrap();
        assert_eq!(parsed.return_code(), Some(0));
        assert_eq!(parsed.output(), &[0xAB]);

        // A confirmation without return code: the property is no function.
        let not_a_function = [0xFA, 0x00, 0x00, 0x01, 0x99];
        let mut bytes = &not_a_function[..];
        let parsed = bytes.parse::<CemiFuncProp<_>>().unwrap();
        assert_eq!(parsed.return_code(), None);
        assert!(parsed.output().is_empty());
    }

    #[test]
    fn reset_frames_are_a_bare_message_code() {
        assert_eq!(CemiMessageCode::from(0xF1), CemiMessageCode::MResetReq);
        assert_eq!(CemiMessageCode::from(0xF0), CemiMessageCode::MResetInd);
        assert_eq!(u8::from(CemiMessageCode::MResetReq), 0xF1);
    }

    #[test]
    fn test_local_mgmt_round_trip() {
        let original = [
            0xF6, // M_PropWrite.req
            0x00, 0x0B, // Object Type = 11
            0x02, // Object Instance = 2
            0x34, // Property ID
            0x20, 0x05, // count=2, start_index=5
            0xAA, 0xBB, // Write data
        ];

        // Parse
        let mut buf = &original[..];
        let parsed = buf.parse::<CemiLocalMgmt<_>>().unwrap();

        assert_eq!(parsed.object_type, 0x000B);
        assert_eq!(parsed.object_instance, 2);
        assert_eq!(parsed.count, 2);
        assert_eq!(parsed.start_index, 5);

        // Serialize back
        let builder = CemiLocalMgmtBuilder {
            message_code: parsed.message_code,
            object_type: parsed.object_type,
            object_instance: parsed.object_instance,
            property_id: parsed.property_id,
            count: parsed.count,
            start_index: parsed.start_index,
            data: parsed.data,
        };

        let mut buffer = [0u8; 32];
        let mut cursor = &mut buffer[..];
        let (written, _) = cursor.serialize(&builder);

        assert_eq!(written, &original);
    }

    #[test]
    fn test_local_mgmt_response_builder() {
        // Parse a read request
        let req = [
            0xFC, // M_PropRead.req
            0x00, 0x00, // Object Type
            0x01, // Object Instance
            0x33, // Property ID
            0x10, 0x01, // count=1, start_index=1
        ];

        let mut buf = &req[..];
        let parsed = buf.parse::<CemiLocalMgmt<_>>().unwrap();

        // Build a success response
        let response_data = [0x42];
        let response_builder = parsed.response_builder(1, 1, &response_data);

        assert_eq!(response_builder.message_code, CemiMessageCode::MPropReadCon);
        assert_eq!(response_builder.object_type, 0x0000);
        assert_eq!(response_builder.property_id, 0x33);

        let mut buffer = [0u8; 32];
        let mut cursor = &mut buffer[..];
        let (written, _) = cursor.serialize(&response_builder);

        let expected = [
            0xFB, // M_PropRead.con
            0x00, 0x00, 0x01, 0x33, // Same addressing
            0x10, 0x01, // count=1, start_index=1
            0x42, // Response data
        ];
        assert_eq!(written, &expected);

        // Build an error response (count=0)
        let error_builder = parsed.response_builder(0, 1, &[]);

        let mut buffer = [0u8; 32];
        let mut cursor = &mut buffer[..];
        let (written, _) = cursor.serialize(&error_builder);

        let expected_err = [
            0xFB, // M_PropRead.con
            0x00, 0x00, 0x01, 0x33, 0x00, 0x01, // count=0, start_index=1
        ];
        assert_eq!(written, &expected_err);
    }

    #[test]
    fn test_message_code_to_confirmation() {
        assert_eq!(CemiMessageCode::MPropReadReq.to_confirmation(), Some(CemiMessageCode::MPropReadCon));
        assert_eq!(CemiMessageCode::MPropWriteReq.to_confirmation(), Some(CemiMessageCode::MPropWriteCon));
        assert_eq!(CemiMessageCode::LDataReq.to_confirmation(), None);
        assert_eq!(CemiMessageCode::MPropReadCon.to_confirmation(), None);
    }

    // ========================================================================
    // cEMI Transport Layer tests
    // ========================================================================

    #[test]
    fn test_transport_parse_t_data_connected_req() {
        // T_Data_Connected.req with a 2-byte TPDU (L=1 means L+1=2 bytes)
        let frame = [
            0x41, // T_Data_Connected.req
            0x00, // Additional Info Length = 0
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 6 reserved zero bytes
            0x01, // L=1 → 2-byte TPDU
            0x00, 0x81, // TPDU (TPCI/APCI + data)
        ];

        let mut buf = &frame[..];
        let parsed = buf.parse::<CemiTransport<_>>().unwrap();

        assert_eq!(parsed.message_code, CemiMessageCode::TDataConnectedReq);
        assert!(parsed.additional_info.is_empty());
        assert_eq!(parsed.tpdu, &[0x00, 0x81]);
    }

    #[test]
    fn test_transport_parse_t_data_individual_req() {
        // T_Data_Individual.req with a 3-byte TPDU (L=2 means L+1=3 bytes)
        let frame = [
            0x4A, // T_Data_Individual.req
            0x00, // Additional Info Length = 0
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 6 reserved zero bytes
            0x02, // L=2 → 3-byte TPDU
            0x43, 0x00, 0x01, // TPDU
        ];

        let mut buf = &frame[..];
        let parsed = buf.parse::<CemiTransport<_>>().unwrap();

        assert_eq!(parsed.message_code, CemiMessageCode::TDataIndividualReq);
        assert_eq!(parsed.tpdu, &[0x43, 0x00, 0x01]);
    }

    #[test]
    fn test_transport_parse_with_additional_info() {
        // T_Data_Connected.req with 2 bytes of additional info, 1-byte TPDU (L=0)
        let frame = [
            0x41, // T_Data_Connected.req
            0x02, // Additional Info Length = 2
            0xAA, 0xBB, // Additional info
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 6 reserved zero bytes
            0x00, // L=0 → 1-byte TPDU
            0x80, // TPDU
        ];

        let mut buf = &frame[..];
        let parsed = buf.parse::<CemiTransport<_>>().unwrap();

        assert_eq!(parsed.message_code, CemiMessageCode::TDataConnectedReq);
        assert_eq!(parsed.additional_info, &[0xAA, 0xBB]);
        assert_eq!(parsed.tpdu, &[0x80]);
    }

    #[test]
    fn test_transport_parse_too_short() {
        // Frame too short to contain reserved bytes
        let frame = [0x41, 0x00, 0x00, 0x00];
        let mut buf = &frame[..];
        assert!(buf.parse::<CemiTransport<_>>().is_err());
    }

    #[test]
    fn test_transport_builder_serialize() {
        let builder = CemiTransportBuilder { message_code: CemiMessageCode::TDataConnectedInd, tpdu: &[0x00, 0x81] };

        let mut buffer = [0u8; 32];
        let mut cursor = &mut buffer[..];
        let (written, _) = cursor.serialize(&builder);

        let expected = [
            0x89, // T_Data_Connected.ind
            0x00, // Additional Info Length = 0
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 6 reserved zero bytes
            0x01, // L=1 → 2-byte TPDU
            0x00, 0x81, // TPDU
        ];
        assert_eq!(written, &expected);
    }

    #[test]
    fn test_transport_builder_empty_tpdu() {
        // Empty TPDU is an edge case — L = saturating_sub(1) = 0
        let builder = CemiTransportBuilder { message_code: CemiMessageCode::TDataIndividualReq, tpdu: &[] };

        assert_eq!(builder.bytes_len(), 9); // MC(1) + AddIL(1) + Reserved(6) + L(1)

        let mut buffer = [0u8; 32];
        let mut cursor = &mut buffer[..];
        let (written, _) = cursor.serialize(&builder);

        assert_eq!(written, &[0x4A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn test_transport_round_trip() {
        let original = [
            0x4A, // T_Data_Individual.req
            0x00, // Additional Info Length = 0
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Reserved
            0x02, // L=2 → 3-byte TPDU
            0x43, 0x00, 0x01, // TPDU
        ];

        // Parse
        let mut buf = &original[..];
        let parsed = buf.parse::<CemiTransport<_>>().unwrap();

        // Serialize back
        let builder = CemiTransportBuilder { message_code: parsed.message_code, tpdu: parsed.tpdu };

        let mut buffer = [0u8; 32];
        let mut cursor = &mut buffer[..];
        let (written, _) = cursor.serialize(&builder);

        assert_eq!(written, &original);
    }

    #[test]
    fn test_message_code_to_indication() {
        assert_eq!(CemiMessageCode::TDataIndividualReq.to_indication(), Some(CemiMessageCode::TDataIndividualInd));
        assert_eq!(CemiMessageCode::TDataConnectedReq.to_indication(), Some(CemiMessageCode::TDataConnectedInd));
        // Non-transport codes return None
        assert_eq!(CemiMessageCode::LDataReq.to_indication(), None);
        assert_eq!(CemiMessageCode::MPropReadReq.to_indication(), None);
        // .ind codes are not .req codes, so also None
        assert_eq!(CemiMessageCode::TDataIndividualInd.to_indication(), None);
    }

    #[test]
    fn test_message_code_is_transport_layer() {
        assert!(CemiMessageCode::TDataIndividualReq.is_transport_layer());
        assert!(CemiMessageCode::TDataIndividualInd.is_transport_layer());
        assert!(CemiMessageCode::TDataConnectedReq.is_transport_layer());
        assert!(CemiMessageCode::TDataConnectedInd.is_transport_layer());
        assert!(!CemiMessageCode::LDataReq.is_transport_layer());
        assert!(!CemiMessageCode::MPropReadReq.is_transport_layer());
    }
}
