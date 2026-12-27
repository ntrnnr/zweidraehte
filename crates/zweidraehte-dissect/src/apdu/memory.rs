//! Services that access memory.

use zweidraehte_proto::messages::apdu::coupler::CouplerMemoryAccess;
use zweidraehte_proto::messages::apdu::memory::{
    MemoryAccess, MemoryBitWrite, MemoryExtendedAccess, MemoryExtendedResponse, MemoryExtendedResult, UserMemoryAccess,
};
use zweidraehte_proto::messages::apdu::property_ext::PropertyReturnCode;

use crate::contents::named_return_code;
use crate::dissect::{Dissect, Read, Response, Service, Write};
use crate::finding::FindingKind;
use crate::load_control::LoadControl;
use crate::scope::Scope;

// ================================================================================
// Pieces
// ================================================================================

struct OctetCount {
    bits: usize,
    count: u8,
}

impl Dissect for OctetCount {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.number("memory.count", "Number of octets", self.bits, self.count);
    }
}

struct Address {
    bits: usize,
    address: u32,
}

impl Dissect for Address {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.hex("memory.address", "Address", self.bits, self.address);
    }
}

/// Data whose length the service states as well.
struct CountedData {
    count: u8,
}

impl Dissect for CountedData {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let announced = usize::from(self.count);
        let present = scope.remaining().len();

        if present < announced {
            scope.finding(FindingKind::CountMismatch { announced, present });
        }
        scope.octets("memory.data", "Data", announced);
    }
}

/// Memory that is addressed by a number of octets and where they start. This
/// is how all services begin that read or write some.
trait MemoryRange {
    fn count(&self) -> u8;

    fn range(&self, scope: &mut Scope<'_>);
}

impl MemoryRange for MemoryAccess<'_> {
    fn count(&self) -> u8 {
        self.count
    }

    fn range(&self, scope: &mut Scope<'_>) {
        scope.add(&OctetCount { bits: 6, count: self.count });
        scope.add(&Address { bits: 16, address: self.address.into() });
    }
}

impl MemoryRange for UserMemoryAccess<'_> {
    fn count(&self) -> u8 {
        self.count
    }

    fn range(&self, scope: &mut Scope<'_>) {
        scope.hex("memory.address_extension", "Address extension", 4, self.addr_ext);
        scope.add(&OctetCount { bits: 4, count: self.count });
        scope.add(&Address { bits: 16, address: self.address_low.into() });
    }
}

impl MemoryRange for MemoryExtendedAccess<'_> {
    fn count(&self) -> u8 {
        self.count
    }

    fn range(&self, scope: &mut Scope<'_>) {
        scope.add(&OctetCount { bits: 8, count: self.count });
        scope.add(&Address { bits: 24, address: self.address });
    }
}

impl MemoryRange for CouplerMemoryAccess<'_> {
    fn count(&self) -> u8 {
        self.count
    }

    fn range(&self, scope: &mut Scope<'_>) {
        scope.add(&OctetCount { bits: 8, count: self.count });
        scope.add(&Address { bits: 16, address: self.address.into() });
    }
}

// ================================================================================
// A_Memory_*
// ================================================================================

impl<T: MemoryRange> Dissect for Read<T> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        self.0.range(scope);
    }
}

impl<'a> Service<'a> for Read<MemoryAccess<'a>> {
    fn parse(message: &'a [u8]) -> Option<Self> {
        MemoryAccess::parse_read(message).map(Self)
    }
}

impl Dissect for Write<MemoryAccess<'_>> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        self.0.range(scope);
        match LoadControl::in_memory(self.0.address, self.0.data) {
            Some(control) => scope.add(&control),
            None => scope.add(&CountedData { count: self.0.count }),
        }
    }
}

impl<'a> Service<'a> for Write<MemoryAccess<'a>> {
    fn parse(message: &'a [u8]) -> Option<Self> {
        MemoryAccess::parse_write(message).map(Self)
    }
}

impl Dissect for Response<MemoryAccess<'_>> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        dissect_response(&self.0, scope);
    }
}

impl<'a> Service<'a> for Response<MemoryAccess<'a>> {
    fn parse(message: &'a [u8]) -> Option<Self> {
        MemoryAccess::parse_write(message).map(Self)
    }
}

/// An answer without octets refuses the request.
fn dissect_response(access: &impl MemoryRange, scope: &mut Scope<'_>) {
    access.range(scope);
    if access.count() == 0 {
        scope.finding(FindingKind::Refused);
    }
    scope.add(&CountedData { count: access.count() });
}

impl Dissect for MemoryBitWrite<'_> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.reserved(4);
        scope.add(&OctetCount { bits: 4, count: self.count });
        scope.add(&Address { bits: 16, address: self.address.into() });
        scope.octets("memory.and", "AND mask", self.and_masks.len());
        scope.octets("memory.xor", "XOR mask", self.xor_masks.len());
    }
}

impl<'a> Service<'a> for MemoryBitWrite<'a> {
    fn parse(message: &'a [u8]) -> Option<Self> {
        Self::parse(message)
    }
}

// ================================================================================
// A_UserMemory_*
// ================================================================================

impl<'a> Service<'a> for Read<UserMemoryAccess<'a>> {
    fn parse(message: &'a [u8]) -> Option<Self> {
        UserMemoryAccess::parse_read(message).map(Self)
    }
}

impl Dissect for Write<UserMemoryAccess<'_>> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        self.0.range(scope);
        scope.add(&CountedData { count: self.0.count });
    }
}

impl<'a> Service<'a> for Write<UserMemoryAccess<'a>> {
    fn parse(message: &'a [u8]) -> Option<Self> {
        UserMemoryAccess::parse_write(message).map(Self)
    }
}

impl Dissect for Response<UserMemoryAccess<'_>> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        dissect_response(&self.0, scope);
    }
}

impl<'a> Service<'a> for Response<UserMemoryAccess<'a>> {
    fn parse(message: &'a [u8]) -> Option<Self> {
        UserMemoryAccess::parse_write(message).map(Self)
    }
}

// ================================================================================
// A_MemoryExtended_*
// ================================================================================

impl<'a> Service<'a> for Read<MemoryExtendedAccess<'a>> {
    fn parse(message: &'a [u8]) -> Option<Self> {
        MemoryExtendedAccess::parse(message).map(Self)
    }
}

impl Dissect for Write<MemoryExtendedAccess<'_>> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        self.0.range(scope);
        scope.add(&CountedData { count: self.0.count });
    }
}

impl<'a> Service<'a> for Write<MemoryExtendedAccess<'a>> {
    fn parse(message: &'a [u8]) -> Option<Self> {
        MemoryExtendedAccess::parse(message).map(Self)
    }
}

/// Return code and address, with which both answers begin.
struct ResultHeader {
    return_code: PropertyReturnCode,
    address: u32,
}

impl From<&MemoryExtendedResult<'_>> for ResultHeader {
    fn from(response: &MemoryExtendedResult<'_>) -> Self {
        Self { return_code: response.return_code, address: response.address }
    }
}

impl Dissect for ResultHeader {
    fn dissect(&self, scope: &mut Scope<'_>) {
        /// Memory knows one more success than properties do (03/03/07
        /// §3.4.9.2.1).
        const SUCCESS_WITH_CRC: u8 = 0x01;

        if u8::from(self.return_code) == SUCCESS_WITH_CRC {
            named_return_code(scope, SUCCESS_WITH_CRC, "E_SUCCESS with CRC");
        } else {
            scope.add(&self.return_code);
        }
        scope.add(&Address { bits: 24, address: self.address });
    }
}

impl Dissect for MemoryExtendedResult<'_> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&ResultHeader::from(self));
        scope.octets("memory.data", "Data", self.data.len());
    }
}

impl<'a> Service<'a> for MemoryExtendedResult<'a> {
    fn parse(message: &'a [u8]) -> Option<Self> {
        MemoryExtendedResponse::parse(message)
    }
}

/// The answer to a write, which can have a CRC over what was written.
pub(super) struct ExtendedWriteResult<'a>(MemoryExtendedResult<'a>);

impl Dissect for ExtendedWriteResult<'_> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&ResultHeader::from(&self.0));
        if let &[high, low] = self.0.data {
            scope.hex("memory.crc", "CRC", 16, u16::from_be_bytes([high, low]));
        }
    }
}

impl<'a> Service<'a> for ExtendedWriteResult<'a> {
    fn parse(message: &'a [u8]) -> Option<Self> {
        MemoryExtendedResponse::parse(message).map(Self)
    }
}

// ================================================================================
// A_FilterTable_*, A_RouterMemory_*
// ================================================================================

impl<'a> Service<'a> for Read<CouplerMemoryAccess<'a>> {
    fn parse(message: &'a [u8]) -> Option<Self> {
        CouplerMemoryAccess::parse_read(message).map(Self)
    }
}

impl Dissect for Write<CouplerMemoryAccess<'_>> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        self.0.range(scope);
        scope.add(&CountedData { count: self.0.count });
    }
}

impl<'a> Service<'a> for Write<CouplerMemoryAccess<'a>> {
    fn parse(message: &'a [u8]) -> Option<Self> {
        // The parser for the data wants all of it, while `CountedData` also
        // shows a part.
        CouplerMemoryAccess::parse_read(message).map(Self)
    }
}

impl Dissect for Response<CouplerMemoryAccess<'_>> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        self.0.range(scope);
        scope.add(&CountedData { count: self.0.count });
    }
}

impl<'a> Service<'a> for Response<CouplerMemoryAccess<'a>> {
    fn parse(message: &'a [u8]) -> Option<Self> {
        CouplerMemoryAccess::parse_read(message).map(Self)
    }
}
