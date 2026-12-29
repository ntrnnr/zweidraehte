//! The application layer (03/03/07).
//!
//! Each service is a type that implements [`Service`]. Where `proto` parses a
//! service into a type of its own, it is that type. Values always come from the
//! parser in `proto`; what stands here is how wide each field is and what it is
//! called.

use zweidraehte_proto::messages::apdu::auth::{AuthorizeRequest, KeyWrite};
use zweidraehte_proto::messages::apdu::coupler::CouplerMemoryAccess;
use zweidraehte_proto::messages::apdu::device::{
    AdcRead, AdcResult, DeviceDescriptorRead, DomainAddressSelectiveRead, UserManufacturerInfo,
};
use zweidraehte_proto::messages::apdu::function_property::FunctionPropertyHeader;
use zweidraehte_proto::messages::apdu::group_value::GroupValue;
use zweidraehte_proto::messages::apdu::link::{LinkRead, LinkResponse, LinkWrite};
use zweidraehte_proto::messages::apdu::memory::{
    MemoryAccess, MemoryBitWrite, MemoryExtendedAccess, MemoryExtendedResult, UserMemoryAccess,
};
use zweidraehte_proto::messages::apdu::network_parameter::NetworkParameterInfoReport;
use zweidraehte_proto::messages::apdu::property::{PropertyDescriptionRead, PropertyValueHeader};
use zweidraehte_proto::messages::apdu::property_ext::{
    FunctionPropertyExtHeader, PropertyExtDescription, PropertyExtDescriptionHeader, PropertyExtValueHeader,
};
use zweidraehte_proto::messages::apdu::system_network_parameter::{
    SystemNetworkParameterRead, SystemNetworkParameterWrite,
};
use zweidraehte_proto::messages::knx::{ApciCode, decode_apci_code, offsets};
use zweidraehte_proto::properties::PropertyDescriptionResponse;

use crate::decrypter::Outcome;
use crate::dissect::{Dissect, Read, Response, Service, Write};
use crate::field::FieldValue;
use crate::finding::FindingKind;
use crate::scope::Scope;

use access::{AuthorizedLevel, KeyLevel};
use address::{
    DomainAddress, DomainAddressOfSerial, NewDomainAddressOfSerial, NewIndividualAddress, NewIndividualAddressOfSerial,
    OwnerOfSerial, SerialNumber,
};
use device::{DeviceDescriptor, Restart};
use memory::ExtendedWriteResult;
use property::WriteConfirmation;
use secure::SecureService;

mod access;
mod address;
mod device;
mod function_property;
mod group_links;
mod group_value;
mod memory;
mod network_parameter;
mod property;
mod secure;

/// The rest of a TPDU behind its TPCI.
pub(crate) struct Apdu {
    /// The telegram in the internal format, which all parsers of `proto` take.
    message: Vec<u8>,
}

impl Apdu {
    /// Bits of the APCI in the octet of the TPCI.
    const APCI_BITS_IN_TPCI: usize = 2;

    pub fn new(header: [u8; 6], tpdu: &[u8]) -> Self {
        Self { message: [&header, tpdu].concat() }
    }

    /// Octets behind the one with the TPCI.
    fn len(&self) -> usize {
        self.message.len() - offsets::MSG_APCI - 1
    }

    /// All ten bits. The code of an unknown service does not tell them.
    fn apci(&self) -> u16 {
        u16::from_be_bytes([self.message[offsets::MSG_APCI], self.message[offsets::MSG_APCI + 1]]) & 0x03FF
    }

    fn service_name(&self, code: ApciCode) -> String {
        match (code, self.apci()) {
            // Shares its code with the request (03/03/07 §3.4.2.2).
            (ApciCode::Restart, 0x3A1) => "A_Restart_Response".to_owned(),
            // A response and a report share this APCI.
            (ApciCode::NetworkParameterInfoReport, _) => "A_NetworkParameter_Response".to_owned(),
            (ApciCode::Other(_), apci) => match name_without_parser(apci) {
                Some(name) => name.to_owned(),
                None => format!("Unknown service {apci:03X}"),
            },
            _ => code.to_string(),
        }
    }

    /// Adds the service, up to the end of the APDU.
    fn add<'a, S: Service<'a>>(&'a self, scope: &mut Scope<'_>) {
        match S::parse(&self.message) {
            Some(service) => {
                scope.add(&service);
                scope.surplus();
            }
            None => {
                scope.undissected(FindingKind::CutOff);
                if S::HAS_KEY {
                    scope.mark_secret();
                }
            }
        }
    }

    /// Which type stands for which service.
    fn add_service(&self, scope: &mut Scope<'_>, code: ApciCode) {
        use ApciCode as Code;

        match code {
            Code::GroupValueRead => self.add::<ReservedBits>(scope),
            Code::GroupValueWrite | Code::GroupValueResponse => self.add::<GroupValue<'_>>(scope),

            Code::IndividualAddressRead | Code::IndividualAddressResponse => self.add::<ReservedBits>(scope),
            Code::IndividualAddressWrite => self.add::<NewIndividualAddress>(scope),
            Code::IndividualAddressSerialNumberRead => self.add::<SerialNumber>(scope),
            Code::IndividualAddressSerialNumberResponse => self.add::<OwnerOfSerial>(scope),
            Code::IndividualAddressSerialNumberWrite => self.add::<NewIndividualAddressOfSerial>(scope),
            Code::DomainAddressRead => self.add::<Nothing>(scope),
            Code::DomainAddressWrite | Code::DomainAddressResponse => self.add::<DomainAddress>(scope),
            Code::DomainAddressSerialNumberRead => self.add::<SerialNumber>(scope),
            Code::DomainAddressSerialNumberResponse => self.add::<DomainAddressOfSerial>(scope),
            Code::DomainAddressSerialNumberWrite => self.add::<NewDomainAddressOfSerial>(scope),
            Code::DomainAddressSelectiveRead => self.add::<DomainAddressSelectiveRead>(scope),

            Code::DeviceDescriptorRead => self.add::<DeviceDescriptorRead>(scope),
            Code::DeviceDescriptorResponse => self.add::<DeviceDescriptor<'_>>(scope),
            Code::AdcRead => self.add::<AdcRead>(scope),
            Code::AdcResponse => self.add::<AdcResult>(scope),
            Code::Restart => self.add::<Restart>(scope),
            Code::UserManufacturerInfoRead => self.add::<Nothing>(scope),
            Code::UserManufacturerInfoResponse => self.add::<UserManufacturerInfo>(scope),

            Code::AuthorizeRequest => self.add::<AuthorizeRequest>(scope),
            Code::AuthorizeResponse => self.add::<AuthorizedLevel>(scope),
            Code::KeyWrite => self.add::<KeyWrite>(scope),
            Code::KeyResponse => self.add::<KeyLevel>(scope),

            Code::MemoryRead => self.add::<Read<MemoryAccess<'_>>>(scope),
            Code::MemoryWrite => self.add::<Write<MemoryAccess<'_>>>(scope),
            Code::MemoryReadResponse => self.add::<Response<MemoryAccess<'_>>>(scope),
            Code::MemoryBitWrite | Code::UserMemoryBitWrite => self.add::<MemoryBitWrite<'_>>(scope),
            Code::UserMemoryRead => self.add::<Read<UserMemoryAccess<'_>>>(scope),
            Code::UserMemoryWrite => self.add::<Write<UserMemoryAccess<'_>>>(scope),
            Code::UserMemoryResponse => self.add::<Response<UserMemoryAccess<'_>>>(scope),
            Code::MemoryExtendedRead => self.add::<Read<MemoryExtendedAccess<'_>>>(scope),
            Code::MemoryExtendedWrite => self.add::<Write<MemoryExtendedAccess<'_>>>(scope),
            Code::MemoryExtendedReadResponse => self.add::<MemoryExtendedResult<'_>>(scope),
            Code::MemoryExtendedWriteResponse => self.add::<ExtendedWriteResult<'_>>(scope),
            Code::FilterTableOpen => self.add::<Nothing>(scope),
            Code::FilterTableRead | Code::RouterMemoryRead => self.add::<Read<CouplerMemoryAccess<'_>>>(scope),
            Code::FilterTableWrite | Code::RouterMemoryWrite => self.add::<Write<CouplerMemoryAccess<'_>>>(scope),
            Code::FilterTableResponse | Code::RouterMemoryResponse => {
                self.add::<Response<CouplerMemoryAccess<'_>>>(scope);
            }

            Code::PropertyValueRead => self.add::<Read<PropertyValueHeader>>(scope),
            Code::PropertyValueWrite => self.add::<Write<PropertyValueHeader>>(scope),
            Code::PropertyValueResponse => self.add::<Response<PropertyValueHeader>>(scope),
            Code::PropertyDescriptionRead => self.add::<PropertyDescriptionRead>(scope),
            Code::PropertyDescriptionResponse => self.add::<PropertyDescriptionResponse>(scope),
            Code::PropertyExtValueRead => self.add::<Read<PropertyExtValueHeader>>(scope),
            Code::PropertyExtValueWriteCon | Code::PropertyExtValueWriteUnCon => {
                self.add::<Write<PropertyExtValueHeader>>(scope);
            }
            Code::PropertyExtValueWriteConRes => self.add::<WriteConfirmation>(scope),
            Code::PropertyExtValueResponse => self.add::<Response<PropertyExtValueHeader>>(scope),
            Code::PropertyExtValueInfoReport => self.add::<property::Report>(scope),
            Code::PropertyExtDescriptionRead => self.add::<PropertyExtDescriptionHeader>(scope),
            Code::PropertyExtDescriptionResponse => self.add::<PropertyExtDescription>(scope),

            Code::FunctionPropertyCommand | Code::FunctionPropertyStateRead => {
                self.add::<Write<FunctionPropertyHeader>>(scope);
            }
            Code::FunctionPropertyStateResponse => self.add::<Response<FunctionPropertyHeader>>(scope),
            Code::FunctionPropertyExtCommand | Code::FunctionPropertyExtStateRead => {
                self.add::<Write<FunctionPropertyExtHeader>>(scope);
            }
            Code::FunctionPropertyExtStateResponse => self.add::<Response<FunctionPropertyExtHeader>>(scope),

            // The request has the layout of the report, up to the test info.
            Code::NetworkParameterRead => self.add::<Read<NetworkParameterInfoReport>>(scope),
            Code::NetworkParameterInfoReport => self.add::<Response<NetworkParameterInfoReport>>(scope),
            Code::NetworkParameterWrite => self.add::<Write<NetworkParameterInfoReport>>(scope),
            Code::SystemNetworkParameterRead => self.add::<Read<SystemNetworkParameterRead>>(scope),
            Code::SystemNetworkParameterResponse => self.add::<Response<SystemNetworkParameterRead>>(scope),
            Code::SystemNetworkParameterWrite => self.add::<SystemNetworkParameterWrite>(scope),

            Code::LinkRead => self.add::<LinkRead>(scope),
            Code::LinkResponse => self.add::<LinkResponse<'_>>(scope),
            Code::LinkWrite => self.add::<LinkWrite>(scope),

            Code::SecureService => self.add::<SecureService<'_>>(scope),

            // Some of these consist of nothing but their APCI.
            Code::Other(_) if scope.remaining().is_empty() && name_without_parser(self.apci()).is_some() => {}
            Code::UserMessage | Code::Escape | Code::Empty | Code::Other(_) => {
                scope.undissected(FindingKind::NotUnderstood);
            }
        }
    }
}

impl Dissect for Apdu {
    fn dissect(&self, scope: &mut Scope<'_>) {
        const LABEL: &str = "Application layer";

        let Some(code) = decode_apci_code(&self.message) else {
            // An APDU has at least the second octet of the APCI.
            scope.group("apdu", LABEL, FieldValue::None, |scope| {
                scope.hex("apdu.apci", "APCI", Self::APCI_BITS_IN_TPCI, self.message[offsets::MSG_APCI] & 0x03);
            });
            scope.finding(FindingKind::CutOff);
            return;
        };
        let name = self.service_name(code);
        scope.summary.service = name.clone().into();

        let bits = Self::APCI_BITS_IN_TPCI + 8 * self.len();
        scope.sized_group(bits, "apdu", LABEL, FieldValue::Text(name.clone().into()), |scope| {
            // Short services keep data in the lower six bits of the APCI.
            let bits = if is_short(code) { 4 } else { 10 };
            scope.named_hex("apdu.apci", "APCI", bits, self.apci() >> (10 - bits), &name);

            self.add_service(scope, code);
        });
        // An envelope has taken what was found out about it.
        if scope.opening.is_some_and(|opening| opening.0 == Outcome::NotSecured) {
            scope.finding_here(FindingKind::NotSecured);
        }
    }
}

fn is_short(code: ApciCode) -> bool {
    u8::from(code) < 0x0F && !matches!(code, ApciCode::UserMessage)
}

/// Services in 03/03/07 Table 1 that `proto` has no code for. They get their
/// name, and their contents are shown as octets. The table is all that the
/// standard has about `A_RouterStatus_*`.
fn name_without_parser(apci: u16) -> Option<&'static str> {
    Some(match apci {
        0x2F8..=0x2FE => "A_UserMsg (manufacturer specific)",
        0x3CD => "A_RouterStatus_Read",
        0x3CE => "A_RouterStatus_Response",
        0x3CF => "A_RouterStatus_Write",
        0x3DF => "A_ServiceInformation_Indication",
        0x3E8 => "A_GroupPropValue_Read",
        0x3E9 => "A_GroupPropValue_Response",
        0x3EA => "A_GroupPropValue_Write",
        0x3EB => "A_GroupPropValue_InfoReport",
        0x3F0 => "A_FileStream_InfoReport",
        _ => return None,
    })
}

// ================================================================================
// Services without data
// ================================================================================

/// The service is only its APCI.
struct Nothing;

impl Dissect for Nothing {
    fn dissect(&self, _: &mut Scope<'_>) {}
}

impl Service<'_> for Nothing {
    fn parse(_: &[u8]) -> Option<Self> {
        Some(Self)
    }
}

/// A short service that has no use for the lower six bits of the APCI.
struct ReservedBits;

impl Dissect for ReservedBits {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.reserved(6);
    }
}

impl Service<'_> for ReservedBits {
    fn parse(_: &[u8]) -> Option<Self> {
        Some(Self)
    }
}
