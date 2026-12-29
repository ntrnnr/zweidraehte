//! Individual addresses and domain addresses, by programming mode or serial
//! number.

use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::messages::apdu::device::{
    DomainAddressSelectiveRead, DomainAddressSerialNumberResponse, DomainAddressSerialNumberWrite,
    IndividualAddressSerialNumberRead, IndividualAddressSerialNumberResponse, IndividualAddressSerialNumberWrite,
    IndividualAddressWrite, IpDomainAddress,
};
use zweidraehte_proto::messages::knx::offsets;

use crate::dissect::{Dissect, Service};
use crate::finding::FindingKind;
use crate::scope::Scope;

// ================================================================================
// Pieces
// ================================================================================

/// The serial number of a device. Alone it is a request.
pub(super) struct SerialNumber;

impl Dissect for SerialNumber {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.octets("address.serial", "Serial number", 6);
    }
}

impl Service<'_> for SerialNumber {
    fn parse(message: &[u8]) -> Option<Self> {
        // The request for the domain address has the same layout.
        IndividualAddressSerialNumberRead::serial_number(message).map(|_| Self)
    }
}

struct NewAddress(IndividualAddress);

impl Dissect for NewAddress {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.individual("address.new", "New address", self.0);
    }
}

/// A domain address up to the end. Its width tells the medium: 2 octets on
/// PL110, 4 on IP and 6 on RF.
pub(super) struct DomainAddress;

impl Dissect for DomainAddress {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.octets("address.domain_octets", "Domain address", scope.remaining().len());
    }
}

impl Service<'_> for DomainAddress {
    fn parse(message: &[u8]) -> Option<Self> {
        (message.len() > offsets::MSG_APCI + 2).then_some(Self)
    }
}

/// The domain address of KNX IP Secure routing (03/03/07 §3.3.7).
struct SecureIpDomain;

impl Dissect for SecureIpDomain {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.octets("address.multicast", "Multicast address", 4);
        scope.octets("address.security_version", "Security version", 1);
        scope.octets("address.backbone_key", "Backbone key", 16);
        scope.mark_secret();
    }
}

// ================================================================================
// Services
// ================================================================================

pub(super) struct NewIndividualAddress(NewAddress);

impl Dissect for NewIndividualAddress {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.reserved(6);
        scope.add(&self.0);
    }
}

impl Service<'_> for NewIndividualAddress {
    fn parse(message: &[u8]) -> Option<Self> {
        let address = IndividualAddressWrite::address_bytes(message)?;

        Some(Self(NewAddress(IndividualAddress::from_bytes(address))))
    }
}

/// The device with a serial number answers for it.
pub(super) struct OwnerOfSerial {
    domain_address: [u8; 2],
}

impl Dissect for OwnerOfSerial {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&SerialNumber);
        scope.hex("address.domain", "Domain address", 16, u16::from_be_bytes(self.domain_address));
        scope.reserved(16);
    }
}

impl Service<'_> for OwnerOfSerial {
    fn parse(message: &[u8]) -> Option<Self> {
        let domain_address = IndividualAddressSerialNumberResponse::domain_address(message)?;

        Some(Self { domain_address })
    }
}

pub(super) struct NewIndividualAddressOfSerial(NewAddress);

impl Dissect for NewIndividualAddressOfSerial {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&SerialNumber);
        scope.add(&self.0);
        scope.reserved(32);
    }
}

impl Service<'_> for NewIndividualAddressOfSerial {
    fn parse(message: &[u8]) -> Option<Self> {
        let address = IndividualAddressSerialNumberWrite::address_bytes(message)?;

        Some(Self(NewAddress(IndividualAddress::from_bytes(address))))
    }
}

pub(super) struct DomainAddressOfSerial;

impl Dissect for DomainAddressOfSerial {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&SerialNumber);
        scope.add(&DomainAddress);
    }
}

impl Service<'_> for DomainAddressOfSerial {
    fn parse(message: &[u8]) -> Option<Self> {
        DomainAddressSerialNumberResponse::serial_number(message).map(|_| Self)
    }
}

pub(super) struct NewDomainAddressOfSerial {
    /// The address comes with a key.
    is_secure: bool,
}

impl Dissect for NewDomainAddressOfSerial {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&SerialNumber);
        if self.is_secure {
            scope.add(&SecureIpDomain);
        } else {
            scope.add(&DomainAddress);
        }
    }
}

impl Service<'_> for NewDomainAddressOfSerial {
    fn parse(message: &[u8]) -> Option<Self> {
        DomainAddressSerialNumberWrite::serial_number(message)?;
        let domain_address = DomainAddressSerialNumberWrite::domain_address(message);

        Some(Self { is_secure: domain_address.len() == IpDomainAddress::SECURE_LENGTH })
    }
}

impl Dissect for DomainAddressSelectiveRead {
    fn dissect(&self, scope: &mut Scope<'_>) {
        const KEY: &str = "address.selection";
        const LABEL: &str = "Type";

        match *self {
            Self::PowerLine { domain_address, start_address, range } => {
                scope.named(KEY, LABEL, 8, Self::POWER_LINE, "PL110");
                scope.hex("address.domain_low", "Domain address, low octet", 8, domain_address);
                scope.individual("address.start", "Start address", start_address);
                scope.number("address.range", "Range", 8, range);
            }
            Self::Rf { first, last } => {
                scope.named(KEY, LABEL, 8, Self::RF, "RF");
                scope.octets("address.domain_first", "First domain address", first.len());
                scope.octets("address.domain_last", "Last domain address", last.len());
                scope.reserved(8);
            }
            Self::Undefined { selection_type } => {
                scope.number(KEY, LABEL, 8, selection_type);
                scope.finding_here(FindingKind::UndefinedValue);
                scope.octets("undissected", "Octets", scope.remaining().len());
            }
            _ => scope.undissected(FindingKind::NotUnderstood),
        }
    }
}

impl Service<'_> for DomainAddressSelectiveRead {
    fn parse(message: &[u8]) -> Option<Self> {
        Self::parse(message)
    }
}
