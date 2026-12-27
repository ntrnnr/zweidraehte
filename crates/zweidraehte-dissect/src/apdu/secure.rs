//! Data Secure (03/03/07 §5): the envelope. What is in it takes a key, which
//! comes in a later step.
// TODO: decrypt S-A_Data and S-A_Sync, and take apart what is only
// authenticated.

use zweidraehte_proto::crypto::scf::{SecureServiceType, SecurityControlField};
use zweidraehte_proto::messages::apdu::secure::{MAC_LEN, SCF, SecureApduRef, SyncReqRef, SyncResRef};

use crate::dissect::{Dissect, Service};
use crate::field::FieldValue;
use crate::finding::FindingKind;
use crate::scope::Scope;

pub(super) struct SecureService<'a> {
    control: u8,
    message: &'a [u8],
}

impl Dissect for SecureService<'_> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let Ok(control) = SecurityControlField::parse(self.control) else {
            scope.hex("secure.control", "Security control field", 8, self.control);
            scope.finding_here(FindingKind::UndefinedValue);
            scope.octets("undissected", "Octets", scope.remaining().len());
            return;
        };
        scope.summary.service = service_name(control.service).into();
        scope.add(&control);

        match control.service {
            SecureServiceType::Data => scope.add_parsed(SecureApduRef::parse(self.message).ok()),
            SecureServiceType::SyncRequest => scope.add_parsed(SyncReqRef::parse(self.message).ok()),
            SecureServiceType::SyncResponse => scope.add_parsed(SyncResRef::parse(self.message).ok()),
        }
    }
}

impl<'a> Service<'a> for SecureService<'a> {
    fn parse(message: &'a [u8]) -> Option<Self> {
        message.get(SCF).map(|&control| Self { control, message })
    }
}

fn service_name(service: SecureServiceType) -> &'static str {
    match service {
        SecureServiceType::Data => "S-A_Data",
        SecureServiceType::SyncRequest => "S-A_Sync_Req",
        SecureServiceType::SyncResponse => "S-A_Sync_Res",
    }
}

impl Dissect for SecurityControlField {
    fn dissect(&self, scope: &mut Scope<'_>) {
        const NO_YES: [&str; 2] = ["No", "Yes"];

        let name = service_name(self.service);
        let algorithm =
            if self.confidentiality { "CCM, authenticated and encrypted" } else { "CCM, authenticated only" };

        scope.group("secure.control", "Security control field", FieldValue::Text(name.into()), |scope| {
            scope.flag("secure.tool_access", "Tool access", self.tool_access, NO_YES);
            scope.reserved(1);
            scope.named("secure.algorithm", "Algorithm", 2, self.confidentiality, algorithm);
            scope.flag("secure.system_broadcast", "System broadcast", self.system_broadcast, NO_YES);
            scope.reserved(1);
            scope.named("secure.service", "Service", 2, self.encode() & 0x03, name);
        });
    }
}

// ================================================================================
// Pieces
// ================================================================================

struct SequenceNumber {
    key: &'static str,
    label: &'static str,
    number: [u8; 6],
}

impl Dissect for SequenceNumber {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let number = self.number.iter().fold(0, |value, &octet| value << 8 | u64::from(octet));

        scope.number(self.key, self.label, 48, number);
    }
}

struct Mac;

impl Dissect for Mac {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.octets("secure.mac", "MAC", MAC_LEN);
    }
}

// ================================================================================
// Services
// ================================================================================

impl Dissect for SecureApduRef<'_> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let is_encrypted = self.scf().is_ok_and(|control| control.confidentiality);
        let label = if is_encrypted { "Encrypted APDU" } else { "APDU" };

        scope.add(&SequenceNumber { key: "secure.sequence", label: "Sequence number", number: self.seq_nr() });
        scope.octets("secure.payload", label, self.payload_len());
        scope.add(&Mac);
    }
}

impl Dissect for SyncReqRef<'_> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.add(&SequenceNumber {
            key: "secure.sequence_local",
            label: "Sequence number of the sender",
            number: self.seq_nr_local(),
        });
        scope.octets("secure.serial", "Serial number", self.knx_serial_number().len());
        scope.octets("secure.challenge", "Encrypted challenge", self.challenge().len());
        scope.add(&Mac);
    }
}

impl Dissect for SyncResRef<'_> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.octets("secure.random", "Challenge XOR random", self.challenge_xor_random().len());
        scope.octets("secure.payload", "Encrypted sequence numbers", self.payload_enc().len());
        scope.add(&Mac);
    }
}
