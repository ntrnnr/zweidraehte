//! Undoes Data Secure (03/03/07 §5) for somebody who only listens.

use std::collections::{HashMap, VecDeque};
use std::fmt;

use zweidraehte_proto::address::{GroupAddress, IndividualAddress};
use zweidraehte_proto::crypto::ccm;
use zweidraehte_proto::crypto::scf::{SecureServiceType, SecurityControlField};
use zweidraehte_proto::messages::apdu::secure::{MAC_LEN, SCF, SecureApduRef, SyncReqRef, SyncResRef};
use zweidraehte_proto::messages::knx::{Ctrl2Field, offsets};

use crate::cemi::{Medium, Message};
use crate::dissect::Dissect;
use crate::field::Destination;
use crate::finding::FindingKind;
use crate::keys::{KeyName, Keys, KnownKey};
use crate::scope::Scope;
use crate::tp1::RawFrame;

/// Follows the telegrams of a bus and decrypts those it has a key for.
///
/// It takes every telegram once, in the order in which they were sent: the
/// answer to a synchronisation can only be read by who saw the request. What
/// comes out is an [`Opening`], to be kept with the telegram and given to
/// [`Dissector::with_opening`](crate::Dissector::with_opening) whenever that is
/// taken apart.
///
/// Nothing is rejected. A device discards a telegram with an old sequence
/// number, for example, and here it is shown, with a finding.
#[derive(Default)]
pub struct Decrypter {
    /// The oldest first.
    requests: VecDeque<SyncRequest>,
    /// The highest sequence number of each counter, and the MAC it came with.
    sequences: HashMap<Counter, (u64, [u8; MAC_LEN])>,
}

/// An `S-A_Sync_Req` that waits for its answer.
struct SyncRequest {
    source: u16,
    challenge: [u8; 6],
    key: [u8; 16],
    name: KeyName,
}

/// Where a sender takes its sequence numbers from (03/03/07 §5).
#[derive(PartialEq, Eq, Hash)]
struct Counter {
    sender: u16,
    /// With tool access there is a counter for each peer. It starts again when
    /// a reset gives the device its FDSK back, hence the key.
    tool_access: Option<(u16, [u8; 16])>,
}

/// What a [`Decrypter`] found out about one telegram.
///
/// It can contain keys that were loaded into a device, so its `Debug` does not
/// tell the contents.
#[derive(Clone, PartialEq, Eq)]
pub struct Opening(pub(crate) Outcome);

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    Opened(Opened),
    /// Nobody knows a key of the group address or of the devices.
    NoKey,
    /// There are keys, and the MAC is wrong with each of them.
    NoKeyFits,
    /// An `S-A_Sync_Res` to a request that was not seen, or not opened.
    RequestUnseen,
    /// A plain telegram to a group address that has a key.
    NotSecured,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Opened {
    pub key: KeyName,
    pub contents: Contents,
    /// The higher sequence number that the sender had used before.
    pub used_before: Option<u64>,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Contents {
    /// They are in the frame, and the MAC is right.
    Authenticated,
    /// Six bits of zero, then the APDU (03/03/07 §5.1.3.5).
    Apdu(Vec<u8>),
    Challenge([u8; 6]),
    SequenceNumbers([u8; 12]),
}

impl fmt::Debug for Opening {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Outcome::Opened(opened) => f.debug_struct("Opened").field("key", &opened.key).finish_non_exhaustive(),
            Outcome::NoKey => f.write_str("NoKey"),
            Outcome::NoKeyFits => f.write_str("NoKeyFits"),
            Outcome::RequestUnseen => f.write_str("RequestUnseen"),
            Outcome::NotSecured => f.write_str("NotSecured"),
        }
    }
}

impl Decrypter {
    /// An answer follows its request within seconds. More than a few are only
    /// open at once when somebody asks many devices.
    const MAX_REQUESTS: usize = 64;

    pub fn new() -> Self {
        Self::default()
    }

    /// Open the next telegram, as [`Dissector::dissect_cemi`] takes it. `None`
    /// means that there is nothing to say about it, as for most plain ones.
    ///
    /// [`Dissector::dissect_cemi`]: crate::Dissector::dissect_cemi
    pub fn open_cemi(&mut self, message: &[u8], medium: Medium, keys: &dyn Keys) -> Option<Opening> {
        self.open(message, &Message { medium }, keys)
    }

    /// The same for a frame as [`Dissector::dissect_tp1`] takes it.
    ///
    /// [`Dissector::dissect_tp1`]: crate::Dissector::dissect_tp1
    pub fn open_tp1(&mut self, frame: &[u8], keys: &dyn Keys) -> Option<Opening> {
        self.open(frame, &RawFrame, keys)
    }

    fn open(&mut self, frame: &[u8], content: &impl Dissect, keys: &dyn Keys) -> Option<Opening> {
        // The dissection finds the telegram in every kind of frame.
        let (dissection, secured) = Scope::dissect_frame(frame, &(), None, content);

        // The MAC of a damaged frame is wrong with every key.
        let is_damaged = |kind: &FindingKind| matches!(kind, FindingKind::CutOff | FindingKind::WrongChecksum { .. });
        if dissection.findings.iter().any(|finding| is_damaged(&finding.kind)) {
            return None;
        }

        let outcome = match (secured, dissection.summary.destination) {
            (Some(message), _) => self.open_message(&message, keys)?,
            (None, Some(Destination::Group(group))) => {
                // Without a key in use the group address may be plain by now.
                let is_secured = keys.of_group(group).iter().any(|key| !key.name.is_replaced);
                is_secured.then_some(Outcome::NotSecured)?
            }
            (None, _) => return None,
        };

        Some(Opening(outcome))
    }

    /// `message` is a telegram in the internal format. `None` means that it is
    /// too short or too long for its service, which the dissection tells.
    fn open_message(&mut self, message: &[u8], keys: &dyn Keys) -> Option<Outcome> {
        let control = SecurityControlField::parse(*message.get(SCF)?).ok()?;

        match control.service {
            SecureServiceType::Data => self.open_data(&SecureApduRef::parse(message).ok()?, message, control, keys),
            SecureServiceType::SyncRequest => self.open_sync_request(&SyncReqRef::parse(message).ok()?, message, keys),
            SecureServiceType::SyncResponse => self.open_sync_response(&SyncResRef::parse(message).ok()?),
        }
    }

    fn open_data(
        &mut self,
        envelope: &SecureApduRef<'_>,
        message: &[u8],
        control: SecurityControlField,
        keys: &dyn Keys,
    ) -> Option<Outcome> {
        let source = source_of(message);
        let context = envelope.ccm_context(source);
        let (scf, mac) = (envelope.scf_byte(), envelope.mac());

        let fitting = Candidates::for_message(message, None, keys).find(|key| {
            if !control.confidentiality {
                let is_right = ccm::verify_mac_auth_only(key, &context, scf, envelope.payload(), &mac).is_ok();
                return is_right.then_some(Contents::Authenticated);
            }

            let mut apdu = envelope.payload().to_vec();
            ccm::verify_and_decrypt(key, &context, scf, &mut apdu, &mac).ok()?;
            Some(Contents::Apdu(apdu))
        });
        let (known, contents) = match fitting {
            Ok(fitting) => fitting,
            Err(outcome) => return Some(outcome),
        };

        let counter =
            Counter { sender: source, tool_access: control.tool_access.then(|| (envelope.dst(), *known.key)) };
        let used_before = self.check_sequence(counter, number_of(envelope.seq_nr()), mac);

        Some(Outcome::Opened(Opened { key: known.name, contents, used_before }))
    }

    /// The highest number that was used before, if `number` is not a new one.
    fn check_sequence(&mut self, counter: Counter, number: u64, mac: [u8; MAC_LEN]) -> Option<u64> {
        let (highest, its_mac) = *self
            .sequences
            .entry(counter)
            .and_modify(|seen| {
                if number > seen.0 {
                    *seen = (number, mac);
                }
            })
            .or_insert((number, mac));

        // The link layer and the transport layer repeat a telegram that nobody
        // acknowledged, with the number that it had.
        ((highest, its_mac) != (number, mac)).then_some(highest)
    }

    fn open_sync_request(&mut self, request: &SyncReqRef<'_>, message: &[u8], keys: &dyn Keys) -> Option<Outcome> {
        let serial = request.knx_serial_number();
        let context = request.ccm_context();

        let fitting = Candidates::for_message(message, Some(serial), keys).find(|key| {
            let mut challenge: [u8; 6] = request.challenge().try_into().expect("the challenge has six octets");
            ccm::verify_and_decrypt_sync_req(
                key,
                &context,
                request.scf_byte(),
                &serial,
                &mut challenge,
                &request.mac(),
            )
            .ok()?;

            Some(challenge)
        });
        let (known, challenge) = match fitting {
            Ok(fitting) => fitting,
            Err(outcome) => return Some(outcome),
        };

        if self.requests.len() == Self::MAX_REQUESTS {
            self.requests.pop_front();
        }
        self.requests.push_back(SyncRequest { source: request.src(), challenge, key: *known.key, name: known.name });

        Some(Outcome::Opened(Opened { key: known.name, contents: Contents::Challenge(challenge), used_before: None }))
    }

    /// The answer has the key of the request, and a nonce that takes the
    /// challenge to calculate (03/03/07 §5.3.2). It does not say which request
    /// it answers, so the MAC has to tell.
    fn open_sync_response(&self, response: &SyncResRef<'_>) -> Option<Outcome> {
        // The answer to a broadcast is one as well.
        let is_asked_by = |request: &&SyncRequest| response.dst() == 0 || response.dst() == request.source;

        // A request that was answered stays, as the answer can be repeated.
        let opened = self.requests.iter().rev().filter(is_asked_by).find_map(|request| {
            let masked = response.challenge_xor_random();
            let random = std::array::from_fn(|index| masked[index] ^ request.challenge[index]);

            let mut numbers = response.payload_enc();
            ccm::verify_and_decrypt_sync_res(
                &request.key,
                &random,
                response.src(),
                response.dst(),
                response.ctrl2_field().ccm_at(),
                response.tpci_apci(),
                response.scf_byte(),
                &mut numbers,
                &response.mac(),
            )
            .ok()?;

            Some(Opened { key: request.name, contents: Contents::SequenceNumbers(numbers), used_before: None })
        });

        Some(opened.map_or(Outcome::RequestUnseen, Outcome::Opened))
    }
}

fn source_of(message: &[u8]) -> u16 {
    u16::from_be_bytes([message[offsets::MSG_SOURCE_ADDR], message[offsets::MSG_SOURCE_ADDR + 1]])
}

/// A sequence number, or a part of one.
pub(crate) fn number_of(octets: [u8; 6]) -> u64 {
    octets.iter().fold(0, |value, &octet| value << 8 | u64::from(octet))
}

/// The keys to try.
struct Candidates<'k> {
    /// Those of whom the telegram names.
    named: Vec<KnownKey<'k>>,
    /// The rest, where the telegram may be about somebody else.
    others: Vec<KnownKey<'k>>,
}

impl<'k> Candidates<'k> {
    fn for_message(message: &[u8], serial: Option<[u8; 6]>, keys: &'k dyn Keys) -> Self {
        let destination = [message[offsets::MSG_DEST_ADDR], message[offsets::MSG_DEST_ADDR + 1]];
        let is_group_addressed = Ctrl2Field::from(message[offsets::MSG_ADDR_TYPE]).is_group_addressed();

        if is_group_addressed && destination != [0, 0] {
            return Self { named: keys.of_group(GroupAddress::from_bytes(&destination)), others: Vec::new() };
        }

        let mut named = Vec::new();
        // All zeroes stand for a device that is named by its address
        // (03/03/07 §5.3.2).
        if let Some(serial) = serial.filter(|serial| *serial != [0; 6]) {
            named.extend(keys.of_serial_number(serial));
        }
        if !is_group_addressed {
            let source = source_of(message).to_be_bytes();

            named.extend(keys.of_device(IndividualAddress::from_bytes(&destination)));
            named.extend(keys.of_device(IndividualAddress::from_bytes(&source)));
        }

        Self { named, others: keys.of_all_devices() }
    }

    /// The first key that `open` succeeds with.
    fn find<T>(self, open: impl Fn(&[u8; 16]) -> Option<T>) -> Result<(KnownKey<'k>, T), Outcome> {
        // A broadcast need not name anybody. It can be from any device then.
        let is_known = !self.named.is_empty();

        self.named.into_iter().chain(self.others).find_map(|known| Some((known, open(known.key)?))).ok_or(if is_known {
            Outcome::NoKeyFits
        } else {
            Outcome::NoKey
        })
    }
}
