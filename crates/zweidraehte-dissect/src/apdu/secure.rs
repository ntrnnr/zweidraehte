//! Data Secure (03/03/07 §5): the envelope, and what is in it if somebody
//! opened it before. What is only authenticated can be read without a key.

use zweidraehte_proto::crypto::scf::{SecureServiceType, SecurityControlField};
use zweidraehte_proto::messages::apdu::secure::{MAC_LEN, SCF, SecureApduRef, SyncReqRef, SyncResRef};

use super::Apdu;
use crate::decrypter::{Contents, Opened, Outcome, number_of};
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
        scope.summary.is_secured = true;

        let Ok(control) = SecurityControlField::parse(self.control) else {
            scope.hex("secure.control", "Security control field", 8, self.control);
            scope.finding_here(FindingKind::UndefinedValue);
            scope.octets("undissected", "Octets", scope.remaining().len());
            return;
        };
        scope.summary.service = service_name(control.service).into();
        scope.add(&control);

        scope.secured(self.message);
        let outcome = scope.opening.take().map(|opening| &opening.0);
        let opened = match outcome {
            Some(Outcome::Opened(opened)) => Some(opened),
            _ => None,
        };

        match control.service {
            SecureServiceType::Data => scope.add_parsed(SecuredData::parse(self.message, opened)),
            SecureServiceType::SyncRequest => scope.add_parsed(SyncReqRef::parse(self.message).ok()),
            SecureServiceType::SyncResponse => scope.add_parsed(SyncResRef::parse(self.message).ok()),
        }

        match outcome {
            Some(Outcome::NoKey) => scope.finding_here(FindingKind::NoKey),
            Some(Outcome::NoKeyFits) => scope.finding_here(FindingKind::NoKeyFits),
            Some(Outcome::RequestUnseen) => scope.finding_here(FindingKind::SyncRequestUnseen),
            // It is about plain telegrams.
            Some(Outcome::NotSecured) | None => {}
            Some(Outcome::Opened(opened)) => self.add_opened(scope, opened),
        }
    }
}

impl SecureService<'_> {
    fn add_opened(&self, scope: &mut Scope<'_>, opened: &Opened) {
        scope.value("secure.key", "Key", 0, FieldValue::Text(opened.key.to_string().into()));

        match &opened.contents {
            Contents::Authenticated => {}
            Contents::Apdu(octets) => {
                let apdu = PlainApdu { message: self.message, octets };
                scope.decrypted(octets, |scope| in_decrypted(scope, &apdu));
            }
            Contents::Challenge(challenge) => {
                scope.decrypted(challenge, |scope| in_decrypted(scope, &Challenge));
            }
            Contents::SequenceNumbers(numbers) => {
                scope.decrypted(numbers, |scope| in_decrypted(scope, &SyncNumbers(*numbers)));
            }
        }
    }
}

/// Everything that was encrypted, as a layer of its own.
fn in_decrypted(scope: &mut Scope<'_>, contents: &impl Dissect) {
    scope.group("secure.decrypted", "Decrypted", FieldValue::None, |scope| scope.add(contents));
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
        scope.number(self.key, self.label, 48, number_of(self.number));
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

struct SecuredData<'a> {
    message: &'a [u8],
    envelope: SecureApduRef<'a>,
    opened: Option<&'a Opened>,
}

impl<'a> SecuredData<'a> {
    fn parse(message: &'a [u8], opened: Option<&'a Opened>) -> Option<Self> {
        Some(Self { message, envelope: SecureApduRef::parse(message).ok()?, opened })
    }
}

impl Dissect for SecuredData<'_> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let envelope = &self.envelope;
        let len = envelope.payload_len();

        scope.add(&SequenceNumber { key: "secure.sequence", label: "Sequence number", number: envelope.seq_nr() });
        if let Some(highest) = self.opened.and_then(|opened| opened.used_before) {
            scope.finding_here(FindingKind::OldSequenceNumber { highest });
        }

        if envelope.scf().is_ok_and(|control| control.confidentiality) {
            scope.octets("secure.payload", "Encrypted APDU", len);
        } else {
            let apdu = PlainApdu { message: self.message, octets: envelope.payload() };
            scope.group_of(len, "secure.apdu", "Authenticated APDU", FieldValue::None, |scope| scope.add(&apdu));
        }
        scope.add(&Mac);
    }
}

/// The APDU in an envelope. Zeroes take the place of its TPCI (03/03/07
/// §5.1.3.5), which stays outside.
struct PlainApdu<'a> {
    /// The telegram around it.
    message: &'a [u8],
    octets: &'a [u8],
}

impl Dissect for PlainApdu<'_> {
    fn dissect(&self, scope: &mut Scope<'_>) {
        const TPCI_BITS: usize = 6;

        let header = self.message.first_chunk().expect("a telegram was found behind its header");

        scope.reserved(TPCI_BITS);
        scope.add(&Apdu::new(*header, self.octets));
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

struct Challenge;

impl Dissect for Challenge {
    fn dissect(&self, scope: &mut Scope<'_>) {
        scope.octets("secure.plain_challenge", "Challenge", 6);
    }
}

/// What an `S-A_Sync_Res` tells: `SeqNr_remote` and `SeqNr_local` of 03/03/07
/// §5.3.2, which are named from the view of who asked.
struct SyncNumbers([u8; 12]);

impl Dissect for SyncNumbers {
    fn dissect(&self, scope: &mut Scope<'_>) {
        let (remote, local) = self.0.split_at(6);
        let number = |octets: &[u8]| octets.try_into().expect("both numbers have six octets");

        scope.add(&SequenceNumber {
            key: "secure.sequence_remote",
            label: "Sequence number of the answering device",
            number: number(remote),
        });
        scope.add(&SequenceNumber {
            key: "secure.sequence_expected",
            label: "Sequence number it expects next",
            number: number(local),
        });
    }
}
