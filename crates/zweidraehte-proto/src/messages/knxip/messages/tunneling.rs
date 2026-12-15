//! KNX/IP Tunneling and Device Configuration Messages
//!
//! This module implements the KNX/IP tunneling protocol messages with a consistent builder pattern.
//!
//! ## Architecture
//!
//! - **Parsed Structs**: Tunneling and device configuration messages that implement `ParsablePacket`
//!   - Do NOT implement `SerializablePacket` (use builders instead)
//!
//! - **Builder Structs**: Builders that implement `SerializablePacket`
//!   - Enable flexible construction and serialization without heap allocation
//!
//! ## Message Types
//!
//! ### Device Configuration
//! - `DeviceConfigurationRequest` / `DeviceConfigurationRequestBuilder` - Send cEMI Local Management frame
//! - `DeviceConfigurationAck` / `DeviceConfigurationAckBuilder` - Acknowledge device configuration request
//!
//! ### Tunneling
//! - `TunnelingRequest` / `TunnelingRequestBuilder` - Send KNX data through tunnel
//! - `TunnelingAck` / `TunnelingAckBuilder` - Acknowledge tunneling request
//! - `TunnelingFeatureGet` / `TunnelingFeatureGetBuilder` - Get tunneling feature
//! - `TunnelingFeatureResponse` / `TunnelingFeatureResponseBuilder` - Feature response
//!
//! ## Connection Lifecycle
//!
//! Connection management messages (`ConnectRequest`, `ConnectResponse`,
//! `ConnectionstateRequest/Response`, `DisconnectRequest/Response`) live in the
//! sibling [`connection`](super::connection) module.

use core::mem;

use zerocopy::{
    FromBytes, Immutable, IntoBytes, KnownLayout, SplitByteSlice, SplitByteSliceMut, Unaligned, big_endian::U16,
};

use crate::{messages::knxip::error::*, util::packets::*};

use super::{KNXnetIPServiceType, KNXnetIPVersion, raw::KNXnetIPHeader};

// Re-import ConnectionStatus from the connection module so that types in this
// module (TunnelingAck, DeviceConfigurationAck) can reference it without
// consumers needing a separate import.
use super::connection::ConnectionStatus;

// ============================================================================
// INTERNAL WIRE FORMAT - ZEROCOPY TYPES
// ============================================================================

mod raw {
    use super::*;

    /// Tunneling request/ack header (4 bytes)
    #[derive(Copy, Clone, Debug, FromBytes, IntoBytes, Unaligned, KnownLayout, Immutable)]
    #[repr(C)]
    pub(super) struct TunnelingHeader {
        pub structure_length: u8,
        pub communication_channel_id: u8,
        pub sequence_counter: u8,
        pub status_or_reserved: u8,
    }

    /// The connection header and Feature Identifier that open every
    /// tunnelling feature service (03_08_04 §5.4.8 to §5.4.11). The
    /// connection header is the same 4 octets as a TUNNELLING_REQUEST's,
    /// its own reserved octet included; the Feature Identifier follows it.
    /// The octet after the identifier is reserved in a get, set or info and
    /// holds the Return Code in a response, so each message handles it.
    #[derive(Copy, Clone, Debug, FromBytes, IntoBytes, Unaligned, KnownLayout, Immutable)]
    #[repr(C)]
    pub(super) struct TunnelingFeatureHeader {
        pub structure_length: u8,
        pub communication_channel_id: u8,
        pub sequence_counter: u8,
        pub reserved: u8,
        pub feature_identifier: u8,
    }
}

/// Size of the connection header that tunnelling and device-management
/// requests carry between the KNXnet/IP header and the cEMI frame.
pub const CONNECTION_HEADER_SIZE: usize = core::mem::size_of::<raw::TunnelingHeader>();

// ============================================================================
// Tunneling Feature IDs (KNX spec 03/08/04 §4.6 Table 3)
// ============================================================================

/// Interface feature identifiers for tunneling connections.
///
/// Used with `TunnelingFeatureGet` / `TunnelingFeatureSet` /
/// `TunnelingFeatureResponse` to query and configure tunnel properties.
pub mod tunneling_feature_id {
    /// Supported EMI type bitmap (1 byte). Always 0x01 (cEMI only).
    pub const SUPPORTED_EMI_TYPE: u8 = 0x01;
    /// Host Device Descriptor Type 0 (2 bytes).
    pub const HOST_DEVICE_DESCRIPTOR_TYPE_0: u8 = 0x02;
    /// Bus connection status (1 byte). 0x01 = connected, 0x00 = disconnected.
    pub const BUS_CONNECTION_STATUS: u8 = 0x03;
    /// KNX manufacturer code (2 bytes).
    pub const KNX_MANUFACTURER_CODE: u8 = 0x04;
    /// Active EMI type (1 byte). Always 0x01 (cEMI).
    pub const ACTIVE_EMI_TYPE: u8 = 0x05;
    /// Individual address of this tunneling connection (2 bytes).
    pub const INDIVIDUAL_ADDRESS: u8 = 0x06;
    /// Maximum APDU length supported by this tunnel connection (2 bytes, big-endian).
    pub const MAX_APDU_LENGTH: u8 = 0x07;
    /// Feature info enable bitmap (1 byte). Controls unsolicited notifications.
    pub const FEATURE_INFO_ENABLE: u8 = 0x08;
}

// ============================================================================
// TUNNELING REQUEST
// ============================================================================

/// KNXnet/IP TUNNELING_REQUEST
///
/// Used to send KNX data through a tunnel connection
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelingRequest {
    pub communication_channel_id: u8,
    pub sequence_counter: u8,
}

impl TunnelingRequest {
    pub fn new(communication_channel_id: u8, sequence_counter: u8) -> Self {
        Self { communication_channel_id, sequence_counter }
    }
}

impl<B: SplitByteSlice> ParsablePacket<B, ()> for TunnelingRequest {
    type Error = ParseError;

    fn parse<BV: BufferView<B>>(buffer: &mut BV, _args: ()) -> Result<Self, Self::Error> {
        let header = buffer.take_obj_front::<KNXnetIPHeader>().ok_or(ParseError::Format)?;

        if KNXnetIPServiceType::from(header.service_type.get()) != KNXnetIPServiceType::TunnelingRequest {
            return Err(ParseError::Format);
        }

        let tun_header = buffer.take_obj_front::<raw::TunnelingHeader>().ok_or(ParseError::Format)?;

        Ok(TunnelingRequest {
            communication_channel_id: tun_header.communication_channel_id,
            sequence_counter: tun_header.sequence_counter,
        })
    }
}

impl TunnelingRequest {
    pub fn into_builder(self) -> TunnelingRequestBuilder<'static> {
        TunnelingRequestBuilder {
            communication_channel_id: self.communication_channel_id,
            sequence_counter: self.sequence_counter,
            payload: None,
        }
    }
}

/// Builder for TunnelingRequest message.
///
/// When `payload` is `Some`, the raw cEMI bytes are appended after the header
/// and the KNXnet/IP total_length accounts for them automatically.
/// When `None`, only the 10-byte header is serialized.
pub struct TunnelingRequestBuilder<'a> {
    pub communication_channel_id: u8,
    pub sequence_counter: u8,
    /// Optional cEMI payload bytes (appended after header).
    pub payload: Option<&'a [u8]>,
}

impl<'a> TunnelingRequestBuilder<'a> {
    /// Create a header-only builder (no cEMI payload).
    pub fn new(communication_channel_id: u8, sequence_counter: u8) -> Self {
        Self { communication_channel_id, sequence_counter, payload: None }
    }

    /// Create a builder with a cEMI payload (pre-serialized bytes).
    pub fn with_payload(communication_channel_id: u8, sequence_counter: u8, payload: &'a [u8]) -> Self {
        Self { communication_channel_id, sequence_counter, payload: Some(payload) }
    }
}

impl SerializablePacket for TunnelingRequestBuilder<'_> {
    fn bytes_len(&self) -> usize {
        let header_len = mem::size_of::<KNXnetIPHeader>() + mem::size_of::<raw::TunnelingHeader>();
        let payload_len = self.payload.map_or(0, |p| p.len());
        header_len + payload_len
    }

    fn serialize<B: SplitByteSliceMut, BV: BufferViewMut<B>>(&self, bv: &mut BV) {
        let header = KNXnetIPHeader {
            header_size: mem::size_of::<KNXnetIPHeader>() as u8,
            version: KNXnetIPVersion::Version10.into(),
            service_type: U16::from(u16::from(KNXnetIPServiceType::TunnelingRequest)),
            total_length: (self.bytes_len() as u16).into(),
        };
        bv.write_obj_front(&header).expect("too few bytes for KNXnet/IP header");

        let tun_header = raw::TunnelingHeader {
            structure_length: mem::size_of::<raw::TunnelingHeader>() as u8,
            communication_channel_id: self.communication_channel_id,
            sequence_counter: self.sequence_counter,
            status_or_reserved: 0,
        };
        bv.write_obj_front(&tun_header).expect("too few bytes for tunneling header");

        if let Some(payload) = self.payload {
            let mut payload_buf = bv.take_front(payload.len()).expect("too few bytes for cEMI payload");
            payload_buf.deref_mut().copy_from_slice(payload);
        }
    }
}

// ============================================================================
// TUNNELING ACK
// ============================================================================

/// KNXnet/IP TUNNELING_ACK
///
/// Acknowledgment for a TUNNELING_REQUEST
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelingAck {
    pub communication_channel_id: u8,
    pub sequence_counter: u8,
    pub status: ConnectionStatus,
}

impl TunnelingAck {
    pub fn new(communication_channel_id: u8, sequence_counter: u8, status: ConnectionStatus) -> Self {
        Self { communication_channel_id, sequence_counter, status }
    }
}

impl<B: SplitByteSlice> ParsablePacket<B, ()> for TunnelingAck {
    type Error = ParseError;

    fn parse<BV: BufferView<B>>(buffer: &mut BV, _args: ()) -> Result<Self, Self::Error> {
        let header = buffer.take_obj_front::<KNXnetIPHeader>().ok_or(ParseError::Format)?;

        if KNXnetIPServiceType::from(header.service_type.get()) != KNXnetIPServiceType::TunnelingAck {
            return Err(ParseError::Format);
        }

        let tun_header = buffer.take_obj_front::<raw::TunnelingHeader>().ok_or(ParseError::Format)?;

        Ok(TunnelingAck {
            communication_channel_id: tun_header.communication_channel_id,
            sequence_counter: tun_header.sequence_counter,
            status: tun_header.status_or_reserved.into(),
        })
    }
}

impl TunnelingAck {
    pub fn into_builder(self) -> TunnelingAckBuilder {
        TunnelingAckBuilder {
            communication_channel_id: self.communication_channel_id,
            sequence_counter: self.sequence_counter,
            status: self.status,
        }
    }
}

/// Builder for TunnelingAck message
pub struct TunnelingAckBuilder {
    pub communication_channel_id: u8,
    pub sequence_counter: u8,
    pub status: ConnectionStatus,
}

impl TunnelingAckBuilder {
    pub fn new(communication_channel_id: u8, sequence_counter: u8, status: ConnectionStatus) -> Self {
        Self { communication_channel_id, sequence_counter, status }
    }
}

impl SerializablePacket for TunnelingAckBuilder {
    fn bytes_len(&self) -> usize {
        mem::size_of::<KNXnetIPHeader>() + mem::size_of::<raw::TunnelingHeader>()
    }

    fn serialize<B: SplitByteSliceMut, BV: BufferViewMut<B>>(&self, bv: &mut BV) {
        let header = KNXnetIPHeader {
            header_size: mem::size_of::<KNXnetIPHeader>() as u8,
            version: KNXnetIPVersion::Version10.into(),
            service_type: U16::from(u16::from(KNXnetIPServiceType::TunnelingAck)),
            total_length: (self.bytes_len() as u16).into(),
        };
        bv.write_obj_front(&header).expect("too few bytes for KNXnet/IP header");

        let tun_header = raw::TunnelingHeader {
            structure_length: mem::size_of::<raw::TunnelingHeader>() as u8,
            communication_channel_id: self.communication_channel_id,
            sequence_counter: self.sequence_counter,
            status_or_reserved: self.status.into(),
        };
        bv.write_obj_front(&tun_header).expect("too few bytes for tunneling header");
    }
}

// ============================================================================
// DEVICE CONFIGURATION REQUEST
// ============================================================================

/// KNXnet/IP DEVICE_CONFIGURATION_REQUEST
///
/// Used to send cEMI Local Management frames over a Device Management connection.
/// Wire format is identical to TunnelingRequest (same 4-byte connection header),
/// but carries M_PropRead/M_PropWrite cEMI frames instead of L_Data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceConfigurationRequest {
    pub communication_channel_id: u8,
    pub sequence_counter: u8,
}

impl DeviceConfigurationRequest {
    pub fn new(communication_channel_id: u8, sequence_counter: u8) -> Self {
        Self { communication_channel_id, sequence_counter }
    }
}

impl<B: SplitByteSlice> ParsablePacket<B, ()> for DeviceConfigurationRequest {
    type Error = ParseError;

    fn parse<BV: BufferView<B>>(buffer: &mut BV, _args: ()) -> Result<Self, Self::Error> {
        let header = buffer.take_obj_front::<KNXnetIPHeader>().ok_or(ParseError::Format)?;

        if KNXnetIPServiceType::from(header.service_type.get()) != KNXnetIPServiceType::DeviceConfigurationRequest {
            return Err(ParseError::Format);
        }

        let tun_header = buffer.take_obj_front::<raw::TunnelingHeader>().ok_or(ParseError::Format)?;

        Ok(DeviceConfigurationRequest {
            communication_channel_id: tun_header.communication_channel_id,
            sequence_counter: tun_header.sequence_counter,
        })
    }
}

impl DeviceConfigurationRequest {
    pub fn into_builder(self) -> DeviceConfigurationRequestBuilder<'static> {
        DeviceConfigurationRequestBuilder {
            communication_channel_id: self.communication_channel_id,
            sequence_counter: self.sequence_counter,
            payload: None,
        }
    }
}

/// Builder for DeviceConfigurationRequest message.
///
/// When `payload` is `Some`, the raw cEMI bytes are appended after the header
/// and the KNXnet/IP total_length accounts for them automatically.
/// When `None`, only the 10-byte header is serialized.
pub struct DeviceConfigurationRequestBuilder<'a> {
    pub communication_channel_id: u8,
    pub sequence_counter: u8,
    /// Optional cEMI Local Management payload bytes (appended after header).
    pub payload: Option<&'a [u8]>,
}

impl<'a> DeviceConfigurationRequestBuilder<'a> {
    /// Create a header-only builder (no cEMI payload).
    pub fn new(communication_channel_id: u8, sequence_counter: u8) -> Self {
        Self { communication_channel_id, sequence_counter, payload: None }
    }

    /// Create a builder with a cEMI payload (pre-serialized bytes).
    pub fn with_payload(communication_channel_id: u8, sequence_counter: u8, payload: &'a [u8]) -> Self {
        Self { communication_channel_id, sequence_counter, payload: Some(payload) }
    }
}

impl SerializablePacket for DeviceConfigurationRequestBuilder<'_> {
    fn bytes_len(&self) -> usize {
        let header_len = mem::size_of::<KNXnetIPHeader>() + mem::size_of::<raw::TunnelingHeader>();
        let payload_len = self.payload.map_or(0, |p| p.len());
        header_len + payload_len
    }

    fn serialize<B: SplitByteSliceMut, BV: BufferViewMut<B>>(&self, bv: &mut BV) {
        let header = KNXnetIPHeader {
            header_size: mem::size_of::<KNXnetIPHeader>() as u8,
            version: KNXnetIPVersion::Version10.into(),
            service_type: U16::from(u16::from(KNXnetIPServiceType::DeviceConfigurationRequest)),
            total_length: (self.bytes_len() as u16).into(),
        };
        bv.write_obj_front(&header).expect("too few bytes for KNXnet/IP header");

        let tun_header = raw::TunnelingHeader {
            structure_length: mem::size_of::<raw::TunnelingHeader>() as u8,
            communication_channel_id: self.communication_channel_id,
            sequence_counter: self.sequence_counter,
            status_or_reserved: 0,
        };
        bv.write_obj_front(&tun_header).expect("too few bytes for connection header");

        if let Some(payload) = self.payload {
            let mut payload_buf = bv.take_front(payload.len()).expect("too few bytes for cEMI payload");
            payload_buf.deref_mut().copy_from_slice(payload);
        }
    }
}

// ============================================================================
// DEVICE CONFIGURATION ACK
// ============================================================================

/// KNXnet/IP DEVICE_CONFIGURATION_ACK
///
/// Acknowledgment for a DEVICE_CONFIGURATION_REQUEST.
/// Wire format is identical to TunnelingAck (same 4-byte connection header).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceConfigurationAck {
    pub communication_channel_id: u8,
    pub sequence_counter: u8,
    pub status: ConnectionStatus,
}

impl DeviceConfigurationAck {
    pub fn new(communication_channel_id: u8, sequence_counter: u8, status: ConnectionStatus) -> Self {
        Self { communication_channel_id, sequence_counter, status }
    }
}

impl<B: SplitByteSlice> ParsablePacket<B, ()> for DeviceConfigurationAck {
    type Error = ParseError;

    fn parse<BV: BufferView<B>>(buffer: &mut BV, _args: ()) -> Result<Self, Self::Error> {
        let header = buffer.take_obj_front::<KNXnetIPHeader>().ok_or(ParseError::Format)?;

        if KNXnetIPServiceType::from(header.service_type.get()) != KNXnetIPServiceType::DeviceConfigurationAck {
            return Err(ParseError::Format);
        }

        let tun_header = buffer.take_obj_front::<raw::TunnelingHeader>().ok_or(ParseError::Format)?;

        Ok(DeviceConfigurationAck {
            communication_channel_id: tun_header.communication_channel_id,
            sequence_counter: tun_header.sequence_counter,
            status: tun_header.status_or_reserved.into(),
        })
    }
}

impl DeviceConfigurationAck {
    pub fn into_builder(self) -> DeviceConfigurationAckBuilder {
        DeviceConfigurationAckBuilder {
            communication_channel_id: self.communication_channel_id,
            sequence_counter: self.sequence_counter,
            status: self.status,
        }
    }
}

/// Builder for DeviceConfigurationAck message
pub struct DeviceConfigurationAckBuilder {
    pub communication_channel_id: u8,
    pub sequence_counter: u8,
    pub status: ConnectionStatus,
}

impl DeviceConfigurationAckBuilder {
    pub fn new(communication_channel_id: u8, sequence_counter: u8, status: ConnectionStatus) -> Self {
        Self { communication_channel_id, sequence_counter, status }
    }
}

impl SerializablePacket for DeviceConfigurationAckBuilder {
    fn bytes_len(&self) -> usize {
        mem::size_of::<KNXnetIPHeader>() + mem::size_of::<raw::TunnelingHeader>()
    }

    fn serialize<B: SplitByteSliceMut, BV: BufferViewMut<B>>(&self, bv: &mut BV) {
        let header = KNXnetIPHeader {
            header_size: mem::size_of::<KNXnetIPHeader>() as u8,
            version: KNXnetIPVersion::Version10.into(),
            service_type: U16::from(u16::from(KNXnetIPServiceType::DeviceConfigurationAck)),
            total_length: (self.bytes_len() as u16).into(),
        };
        bv.write_obj_front(&header).expect("too few bytes for KNXnet/IP header");

        let tun_header = raw::TunnelingHeader {
            structure_length: mem::size_of::<raw::TunnelingHeader>() as u8,
            communication_channel_id: self.communication_channel_id,
            sequence_counter: self.sequence_counter,
            status_or_reserved: self.status.into(),
        };
        bv.write_obj_front(&tun_header).expect("too few bytes for connection header");
    }
}

// ============================================================================
// TUNNELING FEATURE GET
// ============================================================================

/// KNXnet/IP TUNNELING_FEATURE_GET
///
/// Request to get a tunneling feature
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelingFeatureGet {
    pub communication_channel_id: u8,
    pub sequence_counter: u8,
    pub feature_identifier: u8,
}

impl TunnelingFeatureGet {
    pub fn new(communication_channel_id: u8, sequence_counter: u8, feature_identifier: u8) -> Self {
        Self { communication_channel_id, sequence_counter, feature_identifier }
    }
}

impl<B: SplitByteSlice> ParsablePacket<B, ()> for TunnelingFeatureGet {
    type Error = ParseError;

    fn parse<BV: BufferView<B>>(buffer: &mut BV, _args: ()) -> Result<Self, Self::Error> {
        let header = buffer.take_obj_front::<KNXnetIPHeader>().ok_or(ParseError::Format)?;

        if KNXnetIPServiceType::from(header.service_type.get()) != KNXnetIPServiceType::TunnelingFeatureGet {
            return Err(ParseError::Format);
        }

        let feat_header = buffer.take_obj_front::<raw::TunnelingFeatureHeader>().ok_or(ParseError::Format)?;
        buffer.take_byte_front().ok_or(ParseError::Format)?;

        Ok(TunnelingFeatureGet {
            communication_channel_id: feat_header.communication_channel_id,
            sequence_counter: feat_header.sequence_counter,
            feature_identifier: feat_header.feature_identifier,
        })
    }
}

impl TunnelingFeatureGet {
    pub fn into_builder(self) -> TunnelingFeatureGetBuilder {
        TunnelingFeatureGetBuilder {
            communication_channel_id: self.communication_channel_id,
            sequence_counter: self.sequence_counter,
            feature_identifier: self.feature_identifier,
        }
    }
}

/// Builder for TunnelingFeatureGet message
pub struct TunnelingFeatureGetBuilder {
    pub communication_channel_id: u8,
    pub sequence_counter: u8,
    pub feature_identifier: u8,
}

impl TunnelingFeatureGetBuilder {
    pub fn new(communication_channel_id: u8, sequence_counter: u8, feature_identifier: u8) -> Self {
        Self { communication_channel_id, sequence_counter, feature_identifier }
    }
}

impl SerializablePacket for TunnelingFeatureGetBuilder {
    fn bytes_len(&self) -> usize {
        mem::size_of::<KNXnetIPHeader>() + mem::size_of::<raw::TunnelingFeatureHeader>() + 1
    }

    fn serialize<B: SplitByteSliceMut, BV: BufferViewMut<B>>(&self, bv: &mut BV) {
        let header = KNXnetIPHeader {
            header_size: mem::size_of::<KNXnetIPHeader>() as u8,
            version: KNXnetIPVersion::Version10.into(),
            service_type: U16::from(u16::from(KNXnetIPServiceType::TunnelingFeatureGet)),
            total_length: (self.bytes_len() as u16).into(),
        };
        bv.write_obj_front(&header).expect("too few bytes for KNXnet/IP header");

        let feat_header = raw::TunnelingFeatureHeader {
            structure_length: CONNECTION_HEADER_SIZE as u8,
            communication_channel_id: self.communication_channel_id,
            sequence_counter: self.sequence_counter,
            reserved: 0,
            feature_identifier: self.feature_identifier,
        };
        bv.write_obj_front(&feat_header).expect("too few bytes for feature header");
        bv.write_obj_front(&0u8).expect("too few bytes for the reserved octet");
    }
}

// ============================================================================
// TUNNELING FEATURE RESPONSE
// ============================================================================

/// KNXnet/IP TUNNELING_FEATURE_RESPONSE
///
/// Response containing tunneling feature information. The feature value
/// (up to 4 bytes) follows the return code in the wire format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelingFeatureResponse {
    pub communication_channel_id: u8,
    pub sequence_counter: u8,
    pub feature_identifier: u8,
    pub return_code: u8,
    /// Feature value bytes. Only the first `value_len` bytes are valid.
    value: [u8; 4],
    value_len: u8,
}

impl TunnelingFeatureResponse {
    pub fn new(communication_channel_id: u8, sequence_counter: u8, feature_identifier: u8, return_code: u8) -> Self {
        Self {
            communication_channel_id,
            sequence_counter,
            feature_identifier,
            return_code,
            value: [0; 4],
            value_len: 0,
        }
    }

    /// The feature value bytes (empty if return_code != 0 or no value present).
    pub fn value(&self) -> &[u8] {
        &self.value[..self.value_len as usize]
    }

    /// Parse the feature value as a big-endian u16 (e.g., for MAX_APDU_LENGTH).
    /// Returns `None` if the value is not exactly 2 bytes.
    pub fn value_u16(&self) -> Option<u16> {
        if self.value_len == 2 { Some(u16::from_be_bytes([self.value[0], self.value[1]])) } else { None }
    }
}

impl<B: SplitByteSlice> ParsablePacket<B, ()> for TunnelingFeatureResponse {
    type Error = ParseError;

    fn parse<BV: BufferView<B>>(buffer: &mut BV, _args: ()) -> Result<Self, Self::Error> {
        let header = buffer.take_obj_front::<KNXnetIPHeader>().ok_or(ParseError::Format)?;

        if KNXnetIPServiceType::from(header.service_type.get()) != KNXnetIPServiceType::TunnelingFeatureResponse {
            return Err(ParseError::Format);
        }

        let total_len = header.total_length.get() as usize;
        let headers_len = mem::size_of::<KNXnetIPHeader>() + mem::size_of::<raw::TunnelingFeatureHeader>() + 1;

        let feat_header = buffer.take_obj_front::<raw::TunnelingFeatureHeader>().ok_or(ParseError::Format)?;
        let return_code = buffer.take_byte_front().ok_or(ParseError::Format)?;

        // Remaining bytes after the return code are the feature value.
        let value_len = total_len.saturating_sub(headers_len).min(4);
        let mut value = [0u8; 4];
        for byte in value.iter_mut().take(value_len) {
            *byte = buffer.take_byte_front().ok_or(ParseError::Format)?;
        }

        Ok(TunnelingFeatureResponse {
            communication_channel_id: feat_header.communication_channel_id,
            sequence_counter: feat_header.sequence_counter,
            feature_identifier: feat_header.feature_identifier,
            return_code,
            value,
            value_len: value_len as u8,
        })
    }
}

impl TunnelingFeatureResponse {
    pub fn into_builder(self) -> TunnelingFeatureResponseBuilder<'static> {
        TunnelingFeatureResponseBuilder {
            communication_channel_id: self.communication_channel_id,
            sequence_counter: self.sequence_counter,
            feature_identifier: self.feature_identifier,
            return_code: self.return_code,
            feature_value: &[],
        }
    }
}

/// Builder for TunnelingFeatureResponse message.
///
/// The feature value bytes follow the return code. Per the spec, the feature
/// value is only meaningful when `return_code` is 0 (success).
pub struct TunnelingFeatureResponseBuilder<'a> {
    pub communication_channel_id: u8,
    pub sequence_counter: u8,
    pub feature_identifier: u8,
    pub return_code: u8,
    /// Feature value bytes (variable length, typically 1-2 bytes).
    pub feature_value: &'a [u8],
}

impl<'a> TunnelingFeatureResponseBuilder<'a> {
    pub fn new(communication_channel_id: u8, sequence_counter: u8, feature_identifier: u8, return_code: u8) -> Self {
        Self { communication_channel_id, sequence_counter, feature_identifier, return_code, feature_value: &[] }
    }

    /// Create a builder with a feature value payload.
    pub fn with_value(
        communication_channel_id: u8,
        sequence_counter: u8,
        feature_identifier: u8,
        return_code: u8,
        feature_value: &'a [u8],
    ) -> Self {
        Self { communication_channel_id, sequence_counter, feature_identifier, return_code, feature_value }
    }
}

impl SerializablePacket for TunnelingFeatureResponseBuilder<'_> {
    fn bytes_len(&self) -> usize {
        mem::size_of::<KNXnetIPHeader>() + mem::size_of::<raw::TunnelingFeatureHeader>() + 1 + self.feature_value.len()
    }

    fn serialize<B: SplitByteSliceMut, BV: BufferViewMut<B>>(&self, bv: &mut BV) {
        let header = KNXnetIPHeader {
            header_size: mem::size_of::<KNXnetIPHeader>() as u8,
            version: KNXnetIPVersion::Version10.into(),
            service_type: U16::from(u16::from(KNXnetIPServiceType::TunnelingFeatureResponse)),
            total_length: (self.bytes_len() as u16).into(),
        };
        bv.write_obj_front(&header).expect("too few bytes for KNXnet/IP header");

        let feat_header = raw::TunnelingFeatureHeader {
            structure_length: CONNECTION_HEADER_SIZE as u8,
            communication_channel_id: self.communication_channel_id,
            sequence_counter: self.sequence_counter,
            reserved: 0,
            feature_identifier: self.feature_identifier,
        };
        bv.write_obj_front(&feat_header).expect("too few bytes for feature header");

        bv.write_obj_front(&self.return_code).expect("too few bytes for return code");

        if !self.feature_value.is_empty() {
            let mut value_buf = bv.take_front(self.feature_value.len()).expect("too few bytes for feature value");
            value_buf.deref_mut().copy_from_slice(self.feature_value);
        }
    }
}

// ============================================================================
// TUNNELING FEATURE SET
// ============================================================================

/// KNXnet/IP TUNNELING_FEATURE_SET (0x0424)
///
/// Sent by the client to set a tunneling feature value on the server.
/// The feature value follows the feature header and its reserved octet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelingFeatureSet {
    pub communication_channel_id: u8,
    pub sequence_counter: u8,
    pub feature_identifier: u8,
}

impl<B: SplitByteSlice> ParsablePacket<B, ()> for TunnelingFeatureSet {
    type Error = ParseError;

    fn parse<BV: BufferView<B>>(buffer: &mut BV, _args: ()) -> Result<Self, Self::Error> {
        let header = buffer.take_obj_front::<KNXnetIPHeader>().ok_or(ParseError::Format)?;

        if KNXnetIPServiceType::from(header.service_type.get()) != KNXnetIPServiceType::TunnelingFeatureSet {
            return Err(ParseError::Format);
        }

        let feat_header = buffer.take_obj_front::<raw::TunnelingFeatureHeader>().ok_or(ParseError::Format)?;
        buffer.take_byte_front().ok_or(ParseError::Format)?;

        // The remaining bytes in the buffer are the feature value — left for
        // the caller to read since the length is variable.

        Ok(TunnelingFeatureSet {
            communication_channel_id: feat_header.communication_channel_id,
            sequence_counter: feat_header.sequence_counter,
            feature_identifier: feat_header.feature_identifier,
        })
    }
}

/// Builder for TunnelingFeatureSet message (client side).
///
/// The feature value bytes follow the reserved octet after the Feature
/// Identifier, where a response carries its Return Code.
pub struct TunnelingFeatureSetBuilder<'a> {
    pub communication_channel_id: u8,
    pub sequence_counter: u8,
    pub feature_identifier: u8,
    /// Feature value bytes (variable length, typically 1-2 bytes).
    pub feature_value: &'a [u8],
}

impl<'a> TunnelingFeatureSetBuilder<'a> {
    pub fn new(
        communication_channel_id: u8,
        sequence_counter: u8,
        feature_identifier: u8,
        feature_value: &'a [u8],
    ) -> Self {
        Self { communication_channel_id, sequence_counter, feature_identifier, feature_value }
    }
}

impl SerializablePacket for TunnelingFeatureSetBuilder<'_> {
    fn bytes_len(&self) -> usize {
        mem::size_of::<KNXnetIPHeader>() + mem::size_of::<raw::TunnelingFeatureHeader>() + 1 + self.feature_value.len()
    }

    fn serialize<B: SplitByteSliceMut, BV: BufferViewMut<B>>(&self, bv: &mut BV) {
        let header = KNXnetIPHeader {
            header_size: mem::size_of::<KNXnetIPHeader>() as u8,
            version: KNXnetIPVersion::Version10.into(),
            service_type: U16::from(u16::from(KNXnetIPServiceType::TunnelingFeatureSet)),
            total_length: (self.bytes_len() as u16).into(),
        };
        bv.write_obj_front(&header).expect("too few bytes for KNXnet/IP header");

        let feat_header = raw::TunnelingFeatureHeader {
            structure_length: CONNECTION_HEADER_SIZE as u8,
            communication_channel_id: self.communication_channel_id,
            sequence_counter: self.sequence_counter,
            reserved: 0,
            feature_identifier: self.feature_identifier,
        };
        bv.write_obj_front(&feat_header).expect("too few bytes for feature header");
        bv.write_obj_front(&0u8).expect("too few bytes for the reserved octet");

        if !self.feature_value.is_empty() {
            let mut value_buf = bv.take_front(self.feature_value.len()).expect("too few bytes for feature value");
            value_buf.deref_mut().copy_from_slice(self.feature_value);
        }
    }
}

// ============================================================================
// TUNNELING FEATURE INFO
// ============================================================================

/// KNXnet/IP TUNNELING_FEATURE_INFO (0x0425)
///
/// Unsolicited notification sent by the server to all connected tunnel
/// clients when a feature value changes (e.g., bus connection status).
/// Wire format: feature header + feature value bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelingFeatureInfo {
    pub communication_channel_id: u8,
    pub sequence_counter: u8,
    pub feature_identifier: u8,
}

impl<B: SplitByteSlice> ParsablePacket<B, ()> for TunnelingFeatureInfo {
    type Error = ParseError;

    fn parse<BV: BufferView<B>>(buffer: &mut BV, _args: ()) -> Result<Self, Self::Error> {
        let header = buffer.take_obj_front::<KNXnetIPHeader>().ok_or(ParseError::Format)?;

        if KNXnetIPServiceType::from(header.service_type.get()) != KNXnetIPServiceType::TunnelingFeatureInfo {
            return Err(ParseError::Format);
        }

        let feat_header = buffer.take_obj_front::<raw::TunnelingFeatureHeader>().ok_or(ParseError::Format)?;
        buffer.take_byte_front().ok_or(ParseError::Format)?;

        Ok(TunnelingFeatureInfo {
            communication_channel_id: feat_header.communication_channel_id,
            sequence_counter: feat_header.sequence_counter,
            feature_identifier: feat_header.feature_identifier,
        })
    }
}

/// Builder for TunnelingFeatureInfo message
pub struct TunnelingFeatureInfoBuilder<'a> {
    pub communication_channel_id: u8,
    pub sequence_counter: u8,
    pub feature_identifier: u8,
    /// Feature value bytes (variable length).
    pub feature_value: &'a [u8],
}

impl<'a> TunnelingFeatureInfoBuilder<'a> {
    pub fn new(
        communication_channel_id: u8,
        sequence_counter: u8,
        feature_identifier: u8,
        feature_value: &'a [u8],
    ) -> Self {
        Self { communication_channel_id, sequence_counter, feature_identifier, feature_value }
    }
}

impl SerializablePacket for TunnelingFeatureInfoBuilder<'_> {
    fn bytes_len(&self) -> usize {
        mem::size_of::<KNXnetIPHeader>() + mem::size_of::<raw::TunnelingFeatureHeader>() + 1 + self.feature_value.len()
    }

    fn serialize<B: SplitByteSliceMut, BV: BufferViewMut<B>>(&self, bv: &mut BV) {
        let header = KNXnetIPHeader {
            header_size: mem::size_of::<KNXnetIPHeader>() as u8,
            version: KNXnetIPVersion::Version10.into(),
            service_type: U16::from(u16::from(KNXnetIPServiceType::TunnelingFeatureInfo)),
            total_length: (self.bytes_len() as u16).into(),
        };
        bv.write_obj_front(&header).expect("too few bytes for KNXnet/IP header");

        let feat_header = raw::TunnelingFeatureHeader {
            structure_length: CONNECTION_HEADER_SIZE as u8,
            communication_channel_id: self.communication_channel_id,
            sequence_counter: self.sequence_counter,
            reserved: 0,
            feature_identifier: self.feature_identifier,
        };
        bv.write_obj_front(&feat_header).expect("too few bytes for feature header");
        bv.write_obj_front(&0u8).expect("too few bytes for the reserved octet");

        if !self.feature_value.is_empty() {
            let mut value_buf = bv.take_front(self.feature_value.len()).expect("too few bytes for feature value");
            value_buf.deref_mut().copy_from_slice(self.feature_value);
        }
    }
}

// ============================================================================
// TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::packets::{ParseBuffer, SerializeBuffer};

    #[test]
    fn test_tunneling_request_round_trip() {
        let builder = TunnelingRequestBuilder::new(20, 5);

        // Serialize
        let mut buffer = [0u8; 16];
        let mut cursor = &mut buffer[..];
        let (written, _) = cursor.serialize(&builder);

        // Parse
        let mut parse_buf = written;
        let parsed = parse_buf.parse::<TunnelingRequest>().unwrap();

        // Verify
        assert_eq!(parsed.communication_channel_id, 20);
        assert_eq!(parsed.sequence_counter, 5);
    }

    #[test]
    fn test_tunneling_feature_set_round_trip() {
        let builder = TunnelingFeatureSetBuilder::new(20, 5, tunneling_feature_id::FEATURE_INFO_ENABLE, &[0x01]);

        // Serialize
        let mut buffer = [0u8; 16];
        let mut cursor = &mut buffer[..];
        let (written, _) = cursor.serialize(&builder);
        assert_eq!(written.len(), builder.bytes_len());

        // Parse (the feature value bytes stay in the buffer for the caller)
        let mut parse_buf = written;
        let parsed = parse_buf.parse::<TunnelingFeatureSet>().unwrap();

        assert_eq!(parsed.communication_channel_id, 20);
        assert_eq!(parsed.sequence_counter, 5);
        assert_eq!(parsed.feature_identifier, tunneling_feature_id::FEATURE_INFO_ENABLE);
    }

    /// The feature services carry the whole 4-octet connection header, its
    /// reserved octet included, and then the Feature Identifier and a
    /// reserved octet or, in a response, the Return Code (03_08_04 §5.4.8
    /// to §5.4.11). A round trip cannot show a layout both sides get wrong
    /// alike, so these frames are compared with the octets the standard
    /// lays out. An interface given the frame without those two reserved
    /// octets answers nothing, and one at least then sends the connection's
    /// tunnel traffic outside its secure session.
    #[test]
    fn feature_services_carry_the_layout_of_the_standard() {
        let serialized = |builder: &dyn Fn(&mut &mut [u8]) -> usize, buffer: &mut [u8; 32]| {
            let mut cursor = &mut buffer[..];
            let length = builder(&mut cursor);
            buffer[..length].to_vec()
        };
        let mut buffer = [0u8; 32];

        let get = TunnelingFeatureGetBuilder::new(0x10, 0, tunneling_feature_id::MAX_APDU_LENGTH);
        assert_eq!(serialized(&|cursor| cursor.serialize(&get).0.len(), &mut buffer), [
            0x06, 0x10, 0x04, 0x22, 0x00, 0x0C, 0x04, 0x10, 0x00, 0x00, 0x07, 0x00
        ],);

        let set = TunnelingFeatureSetBuilder::new(0x10, 1, tunneling_feature_id::FEATURE_INFO_ENABLE, &[0x01]);
        assert_eq!(serialized(&|cursor| cursor.serialize(&set).0.len(), &mut buffer), [
            0x06, 0x10, 0x04, 0x24, 0x00, 0x0D, 0x04, 0x10, 0x01, 0x00, 0x08, 0x00, 0x01
        ],);

        let info = TunnelingFeatureInfoBuilder::new(0x10, 2, 0x03, &[0x01]);
        assert_eq!(serialized(&|cursor| cursor.serialize(&info).0.len(), &mut buffer), [
            0x06, 0x10, 0x04, 0x25, 0x00, 0x0D, 0x04, 0x10, 0x02, 0x00, 0x03, 0x00, 0x01
        ],);

        // A server's answer: maximum APDU length 254, return code 0.
        let mut response: &[u8] = &[0x06, 0x10, 0x04, 0x23, 0x00, 0x0E, 0x04, 0x10, 0x00, 0x00, 0x07, 0x00, 0x00, 0xFE];
        let response = response.parse::<TunnelingFeatureResponse>().expect("a well-formed response");

        assert_eq!(response.communication_channel_id, 0x10);
        assert_eq!(response.feature_identifier, tunneling_feature_id::MAX_APDU_LENGTH);
        assert_eq!(response.return_code, 0);
        assert_eq!(response.value_u16(), Some(254));

        // Each frame parses back to what it was built from.
        let mut get: &[u8] = &[0x06, 0x10, 0x04, 0x22, 0x00, 0x0C, 0x04, 0x10, 0x00, 0x00, 0x07, 0x00];
        let get = get.parse::<TunnelingFeatureGet>().expect("a well-formed get");

        assert_eq!((get.communication_channel_id, get.feature_identifier), (0x10, 0x07));
    }

    #[test]
    fn test_tunneling_ack_round_trip() {
        let builder = TunnelingAckBuilder::new(20, 5, ConnectionStatus::NoError);

        // Serialize
        let mut buffer = [0u8; 16];
        let mut cursor = &mut buffer[..];
        let (written, _) = cursor.serialize(&builder);

        // Parse
        let mut parse_buf = written;
        let parsed = parse_buf.parse::<TunnelingAck>().unwrap();

        // Verify
        assert_eq!(parsed.communication_channel_id, 20);
        assert_eq!(parsed.sequence_counter, 5);
        assert_eq!(parsed.status, ConnectionStatus::NoError);
    }

    #[test]
    fn test_device_configuration_request_round_trip() {
        let builder = DeviceConfigurationRequestBuilder::new(30, 7);

        // Serialize
        let mut buffer = [0u8; 16];
        let mut cursor = &mut buffer[..];
        let (written, _) = cursor.serialize(&builder);

        // Parse
        let mut parse_buf = written;
        let parsed = parse_buf.parse::<DeviceConfigurationRequest>().unwrap();

        // Verify
        assert_eq!(parsed.communication_channel_id, 30);
        assert_eq!(parsed.sequence_counter, 7);
    }

    #[test]
    fn test_device_configuration_ack_round_trip() {
        let builder = DeviceConfigurationAckBuilder::new(30, 7, ConnectionStatus::NoError);

        // Serialize
        let mut buffer = [0u8; 16];
        let mut cursor = &mut buffer[..];
        let (written, _) = cursor.serialize(&builder);

        // Parse
        let mut parse_buf = written;
        let parsed = parse_buf.parse::<DeviceConfigurationAck>().unwrap();

        // Verify
        assert_eq!(parsed.communication_channel_id, 30);
        assert_eq!(parsed.sequence_counter, 7);
        assert_eq!(parsed.status, ConnectionStatus::NoError);
    }

    #[test]
    fn test_tunneling_feature_get_round_trip() {
        let builder = TunnelingFeatureGetBuilder::new(25, 3, 0x01);

        // Serialize
        let mut buffer = [0u8; 16];
        let mut cursor = &mut buffer[..];
        let (written, _) = cursor.serialize(&builder);

        // Parse
        let mut parse_buf = written;
        let parsed = parse_buf.parse::<TunnelingFeatureGet>().unwrap();

        // Verify
        assert_eq!(parsed.communication_channel_id, 25);
        assert_eq!(parsed.sequence_counter, 3);
        assert_eq!(parsed.feature_identifier, 0x01);
    }

    #[test]
    fn test_tunneling_feature_response_round_trip() {
        let builder = TunnelingFeatureResponseBuilder::new(25, 3, 0x01, 0x00);

        // Serialize
        let mut buffer = [0u8; 32];
        let mut cursor = &mut buffer[..];
        let (written, _) = cursor.serialize(&builder);

        // Parse
        let mut parse_buf = written;
        let parsed = parse_buf.parse::<TunnelingFeatureResponse>().unwrap();

        // Verify
        assert_eq!(parsed.communication_channel_id, 25);
        assert_eq!(parsed.sequence_counter, 3);
        assert_eq!(parsed.feature_identifier, 0x01);
        assert_eq!(parsed.return_code, 0x00);
        assert_eq!(parsed.value(), &[]);
    }

    #[test]
    fn test_tunneling_feature_response_with_value() {
        // MAX_APDU_LENGTH response: 2 bytes, big-endian 254
        let builder =
            TunnelingFeatureResponseBuilder::with_value(25, 3, tunneling_feature_id::MAX_APDU_LENGTH, 0x00, &[
                0x00, 0xFE,
            ]);

        let mut buffer = [0u8; 32];
        let mut cursor = &mut buffer[..];
        let (written, _) = cursor.serialize(&builder);

        let mut parse_buf = written;
        let parsed = parse_buf.parse::<TunnelingFeatureResponse>().unwrap();

        assert_eq!(parsed.feature_identifier, 0x07);
        assert_eq!(parsed.return_code, 0x00);
        assert_eq!(parsed.value(), &[0x00, 0xFE]);
        assert_eq!(parsed.value_u16(), Some(254));
    }
}
