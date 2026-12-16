//! Typed wrappers for KNX management service results, APCI mapping, and
//! response matching.
//!
//! Request construction is handled by the proto crate's APDU writers
//! (`PropertyValueResponse::write`, `FunctionPropertyHeader::write`, etc.)
//! and `KnxMessageBuffer::set_apci_code`. This module provides result types
//! for parsed responses, the request→response APCI mapping, and the pure
//! matcher the driver uses to pick a procedure's answer out of the bus
//! traffic.

mod memory;
mod property;
pub(super) use memory::{MemoryFamily, MemoryTransfer};
pub(super) use property::{ClassicProperty, ExtendedProperty, validate_extended_target};

use std::time::Duration;

use crate::bus::{BusError as Error, BusResult as Result};
use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::dpt::InterfaceObjectType;
use zweidraehte_proto::messages::apdu::property_ext::PropertyExtDescription;
use zweidraehte_proto::messages::knx::{ApciCode, decode_apci_code, offsets};

/// How long a management procedure waits for the device's answer once the
/// request is out (03/05/02 §1.3 connectionless/connected response time).
pub const RESPONSE_TIMEOUT: Duration = Duration::from_secs(3);

// ============================================================================
// Result types
// ============================================================================

/// Result of a function property command or state read.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct FunctionPropertyResult {
    pub return_code: u8,
    pub data: Vec<u8>,
}

/// Property address used by KNX management services.
///
/// `Indexed` uses the standard property services (03/03/07): an object index
/// and a one-octet property ID. `Extended` uses AN163 extended addressing by
/// object type and one-based instance, with a 12-bit property ID. Each
/// property operation on [`DeviceConnection`](crate::DeviceConnection)
/// selects its service from this addressing.
///
/// Exhaustive by design: KNX defines exactly these two property addressing
/// forms, and the procedure IR uses this type as an operand.
///
/// The variants stay open so callers and the IR can match on them, which
/// means a caller can also build an extended address the wire cannot carry
/// (instance zero, or a field beyond twelve bits). Prefer [`indexed`] and
/// [`extended`], which refuse such an address where it is made. Every
/// service, connected or connectionless, checks again before it sends, so a
/// hand-built invalid address fails with an error before any I/O.
///
/// [`indexed`]: Self::indexed
/// [`extended`]: Self::extended
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PropertyAddress {
    Indexed { object_index: u8, property_id: u8 },
    Extended { object_type: InterfaceObjectType, object_instance: u16, property_id: u16 },
}

impl PropertyAddress {
    /// Standard addressing for a property ID constant such as
    /// [`pid::SERIAL_NUMBER`](crate::pid::SERIAL_NUMBER), which must fit one
    /// octet.
    pub fn indexed(object_index: u8, property_id: u16) -> Result<Self> {
        let property_id =
            u8::try_from(property_id).map_err(|_| Error::Parse("classic property identifier exceeds one octet"))?;
        Ok(Self::Indexed { object_index, property_id })
    }

    /// Extended addressing of a property by its object's type and
    /// one-based instance. The instance and the property identifier are
    /// twelve bits each on the wire and no object has instance zero, so
    /// anything else is refused here, where the address is made, rather
    /// than by the service that would have to send it.
    pub fn extended(object_type: InterfaceObjectType, object_instance: u16, property_id: u16) -> Result<Self> {
        validate_extended_target(object_instance, property_id)?;

        Ok(Self::Extended { object_type, object_instance, property_id })
    }

    /// Bytes of a property request's APDU that precede its data.
    pub const fn overhead(self) -> u16 {
        match self {
            Self::Indexed { .. } => 5,
            Self::Extended { .. } => 9,
        }
    }

    /// Most elements one request can carry.
    pub const fn max_count(self) -> usize {
        match self {
            Self::Indexed { .. } => 15,
            Self::Extended { .. } => 255,
        }
    }

    /// Highest start index the service can encode.
    pub const fn max_start(self) -> u16 {
        match self {
            Self::Indexed { .. } => 0xFFF,
            Self::Extended { .. } => u16::MAX,
        }
    }
}

/// Result of a property description read, for either addressing.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PropertyDescription {
    pub prop_id: u16,
    pub prop_idx: u16,
    pub write_enabled: bool,
    pub pdt: u8,
    pub max_elements: u16,
    pub read_access: u8,
    pub write_access: u8,
}

impl PropertyDescription {
    /// A negative response: the device does not describe this property.
    ///
    /// 03/03/07 has both description services zero the write enable, type,
    /// element count and access fields. Devices in the field fill the access
    /// octet anyway: an MDT TAL5502 (mask 0705h) answers access `FF`, a
    /// Merten device with mask 0020h `30`. The decision therefore rests on
    /// the type and the element count alone. Type 0 is `PDT_CONTROL`, but a
    /// property that exists has room for at least one element, so a zero
    /// count with it marks the negative response.
    pub fn is_absent(&self) -> bool {
        self.pdt == 0 && self.max_elements == 0
    }

    pub(super) fn from_extended(description: PropertyExtDescription) -> Self {
        Self {
            prop_id: description.prop_id,
            prop_idx: description.prop_idx,
            write_enabled: description.writeable,
            pdt: description.pdt,
            max_elements: description.max_elements,
            read_access: description.read_level,
            write_access: description.write_level,
        }
    }

    /// Parse an `A_PropertyDescription_Response` from an internal-format
    /// frame.
    pub(super) fn parse(buf: &[u8]) -> Option<Self> {
        // APCI(2) + obj_idx + prop_id + prop_idx + type + max_elems(2) + access.
        if buf.len() < offsets::MSG_APCI + 9 {
            return None;
        }

        let base = offsets::MSG_APCI;
        let type_byte = buf[base + 5];

        Some(Self {
            prop_id: buf[base + 3] as u16,
            prop_idx: u16::from(buf[base + 4]),
            write_enabled: (type_byte & 0x80) != 0,
            pdt: type_byte & 0x3F,
            max_elements: u16::from_be_bytes([buf[base + 6], buf[base + 7]]),
            read_access: (buf[base + 8] >> 4) & 0x0F,
            write_access: buf[base + 8] & 0x0F,
        })
    }
}

// ============================================================================
// APCI request/response mapping
// ============================================================================

/// Map a request APCI code to the expected response APCI code.
pub fn expected_response_apci(request: ApciCode) -> Option<ApciCode> {
    match request {
        ApciCode::AdcRead => Some(ApciCode::AdcResponse),
        ApciCode::DeviceDescriptorRead => Some(ApciCode::DeviceDescriptorResponse),
        ApciCode::PropertyValueRead | ApciCode::PropertyValueWrite => Some(ApciCode::PropertyValueResponse),
        ApciCode::PropertyExtValueRead => Some(ApciCode::PropertyExtValueResponse),
        ApciCode::PropertyExtDescriptionRead => Some(ApciCode::PropertyExtDescriptionResponse),
        ApciCode::PropertyExtValueWriteCon => Some(ApciCode::PropertyExtValueWriteConRes),
        ApciCode::PropertyDescriptionRead => Some(ApciCode::PropertyDescriptionResponse),
        ApciCode::FunctionPropertyCommand | ApciCode::FunctionPropertyStateRead => {
            Some(ApciCode::FunctionPropertyStateResponse)
        }
        ApciCode::FunctionPropertyExtCommand | ApciCode::FunctionPropertyExtStateRead => {
            Some(ApciCode::FunctionPropertyExtStateResponse)
        }
        ApciCode::MemoryRead => Some(ApciCode::MemoryReadResponse),
        ApciCode::MemoryExtendedRead => Some(ApciCode::MemoryExtendedReadResponse),
        ApciCode::MemoryExtendedWrite => Some(ApciCode::MemoryExtendedWriteResponse),
        ApciCode::UserMemoryRead => Some(ApciCode::UserMemoryResponse),
        ApciCode::FilterTableRead => Some(ApciCode::FilterTableResponse),
        ApciCode::RouterMemoryRead => Some(ApciCode::RouterMemoryResponse),
        ApciCode::AuthorizeRequest => Some(ApciCode::AuthorizeResponse),
        ApciCode::KeyWrite => Some(ApciCode::KeyResponse),
        ApciCode::IndividualAddressRead => Some(ApciCode::IndividualAddressResponse),
        ApciCode::IndividualAddressSerialNumberRead => Some(ApciCode::IndividualAddressSerialNumberResponse),
        _ => None,
    }
}

// ============================================================================
// Response matching
// ============================================================================

/// Filter deciding whether a received application frame answers the
/// procedure currently in flight.
///
/// Both filters are optional: `source` guards against another device
/// talking at the same time, `apci` against unrelated services from the
/// same device (e.g. a spontaneous info report).
#[derive(Debug, Clone, Copy)]
pub struct ResponseMatcher {
    pub source: Option<IndividualAddress>,
    pub apci: Option<ApciCode>,
}

impl ResponseMatcher {
    /// Check an internal-format frame against the filters.
    pub fn matches(&self, internal: &[u8]) -> bool {
        if internal.len() < offsets::MSG_APCI + 1 {
            return false;
        }

        if let Some(expected) = self.source {
            let source =
                IndividualAddress::from_bytes(&internal[offsets::MSG_SOURCE_ADDR..offsets::MSG_SOURCE_ADDR + 2]);
            if source != expected {
                return false;
            }
        }

        if let Some(expected) = self.apci
            && decode_apci_code(internal) != Some(expected)
        {
            return false;
        }

        true
    }
}

impl FunctionPropertyResult {
    pub(crate) fn parse(buf: &[u8], object: u8, property: u16) -> crate::bus::BusResult<Self> {
        let response = zweidraehte_proto::messages::apdu::function_property::FunctionPropertyResponse::parse(buf)
            .ok_or(crate::bus::BusError::Parse("FunctionPropertyResponse too short"))?;
        if (response.object_idx, response.prop_id) != (object, property) {
            return Err(Error::UnexpectedResponse);
        }

        Ok(Self { return_code: response.return_code, data: response.data(buf).to_vec() })
    }

    pub(crate) fn parse_extended(
        buf: &[u8],
        object_type: u16,
        instance: u16,
        property: u16,
    ) -> crate::bus::BusResult<Self> {
        let header = zweidraehte_proto::messages::apdu::property_ext::FunctionPropertyExtHeader::parse(buf)
            .ok_or(crate::bus::BusError::Parse("FunctionPropertyExtStateResponse too short"))?;
        if (header.object_type, header.object_instance, header.prop_id) != (object_type, instance, property) {
            return Err(crate::bus::BusError::UnexpectedResponse);
        }

        let (return_code, data) = header
            .data(buf)
            .split_first()
            .ok_or(crate::bus::BusError::Parse("FunctionPropertyExtStateResponse has no return code"))?;

        Ok(Self { return_code: *return_code, data: data.to_vec() })
    }
}

pub(crate) fn validate_apdu_length(message_length: usize, secure: bool) -> Result<()> {
    use zweidraehte_proto::messages::apdu::secure::OVERHEAD;

    // cEMI's length field counts octets after the first TPCI octet. Enforce
    // that representation here; negotiated transfer limits belong to callers.
    let budget = usize::from(u8::MAX) - if secure { OVERHEAD } else { 0 };
    if message_length.saturating_sub(offsets::MSG_TPCI + 1) > budget {
        return Err(Error::Parse("management request exceeds the wire length field"));
    }

    Ok(())
}

#[cfg(test)]
#[test]
fn management_wire_length_retains_the_final_representable_octet() {
    use zweidraehte_proto::messages::apdu::secure::OVERHEAD;
    for secure in [false, true] {
        let boundary = offsets::MSG_TPCI + 1 + usize::from(u8::MAX) - if secure { OVERHEAD } else { 0 };
        validate_apdu_length(boundary, secure).expect("final representable NPDU length");
        assert!(validate_apdu_length(boundary + 1, secure).is_err());
    }
}

/// A negative description response is recognised by its zero type and
/// element count, whatever the device puts in the access octet; a
/// `PDT_CONTROL` property with room for an element is not negative.
#[cfg(test)]
#[test]
fn a_negative_description_ignores_the_access_octet() {
    // obj_idx, prop_id, prop_idx, type, max_elems (2), access after the APCI.
    let response = |type_byte: u8, max_elements: u16, access: u8| {
        let mut buf = vec![0u8; offsets::MSG_APCI];
        let [high, low] = max_elements.to_be_bytes();
        buf.extend_from_slice(&[0x03, 0xD9, 0, 5, 0, type_byte, high, low, access]);
        PropertyDescription::parse(&buf).expect("the response is long enough")
    };

    for access in [0x00, 0xFF, 0x30] {
        assert!(response(0x00, 0, access).is_absent(), "access {access:02X}");
    }
    assert!(!response(0x80, 1, 0x32).is_absent(), "a writable PDT_CONTROL property exists");
}
