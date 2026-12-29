//! Data Secure (03/03/07 §5), with and without the right key.

mod common;

use zweidraehte_dissect::compose::{Draft, Recipient};
use zweidraehte_dissect::{
    Decrypter, Dissection, Dissector, FindingKind, KeyKind, KeyName, KeyOwner, Keys, KnownKey, Medium, SourceKind,
    Value, dissect_cemi,
};
use zweidraehte_proto::address::{GroupAddress, IndividualAddress};
use zweidraehte_proto::crypto::ccm;
use zweidraehte_proto::messages::apdu::secure::{OVERHEAD, SecureApduRef, wrap_plaintext};

/// The key of all examples in annex C.
const TOOL_KEY: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const GROUP_KEY: [u8; 16] = [0x47; 16];
const OLD_GROUP_KEY: [u8; 16] = [0x46; 16];

const DEVICE: IndividualAddress = IndividualAddress([0xFF, 0x00]);
const SERIAL: [u8; 6] = [0x00, 0xFA, 0x12, 0x34, 0x56, 0x78];

// The examples of 03/03/07 annex C.1, as `L_Data.ind`.
const WRITE: &str = "2900 3C60 FF67 FF00 22 03F1 90 000000000004
    6767242A2308CA76A11774214EE4CF5D94909F743D05 0D8FC168";
const ANSWER: &str = "2900 3C60 FF00 FF67 22 03F1 90 000000000003
    706F533105503557CB2B24F1DD341B60B7E017ECD6B0 6849A72B";
const SYNC_REQUEST: &str = "2900 3C60 FF67 FF00 18 43F1 92 000000000001 000000000000 C1CF4506F09B D79FAB55";
const SYNC_RESPONSE: &str = "2900 3C60 FF00 FF67 18 43F1 93 AAAAAAAAAAA9 9C023AD25E146470693E638D 5B70CAC4";

/// Keys with their names, in the order in which they are tried.
#[derive(Default)]
struct KeyList(Vec<([u8; 16], KeyName)>);

/// Keys of group addresses that do not use them any more.
struct TurnedOff(KeyList);

impl KeyList {
    fn with(mut self, key: [u8; 16], kind: KeyKind, owner: KeyOwner, is_replaced: bool) -> Self {
        self.0.push((key, KeyName { kind, owner, is_replaced }));

        self
    }

    fn select(&self, is_wanted: impl Fn(KeyOwner) -> bool) -> Vec<KnownKey<'_>> {
        let wanted = self.0.iter().filter(|(_, name)| is_wanted(name.owner));

        wanted.map(|(key, name)| KnownKey { key, name: *name }).collect()
    }
}

impl Keys for KeyList {
    fn of_group(&self, group: GroupAddress) -> Vec<KnownKey<'_>> {
        self.select(|owner| owner == KeyOwner::Group(group))
    }

    fn is_secured(&self, group: GroupAddress) -> bool {
        !self.of_group(group).is_empty()
    }

    fn of_device(&self, address: IndividualAddress) -> Vec<KnownKey<'_>> {
        self.select(|owner| owner == KeyOwner::Device(address))
    }

    fn of_serial_number(&self, serial: [u8; 6]) -> Vec<KnownKey<'_>> {
        self.select(|owner| owner == KeyOwner::SerialNumber(serial))
    }

    fn of_all_devices(&self) -> Vec<KnownKey<'_>> {
        self.select(|owner| !matches!(owner, KeyOwner::Group(_)))
    }
}

impl Keys for TurnedOff {
    fn of_group(&self, group: GroupAddress) -> Vec<KnownKey<'_>> {
        self.0.of_group(group)
    }

    fn is_secured(&self, _group: GroupAddress) -> bool {
        false
    }

    fn of_device(&self, address: IndividualAddress) -> Vec<KnownKey<'_>> {
        self.0.of_device(address)
    }

    fn of_serial_number(&self, serial: [u8; 6]) -> Vec<KnownKey<'_>> {
        self.0.of_serial_number(serial)
    }

    fn of_all_devices(&self) -> Vec<KnownKey<'_>> {
        self.0.of_all_devices()
    }
}

fn tool_key() -> KeyList {
    KeyList::default().with(TOOL_KEY, KeyKind::ToolKey, KeyOwner::Device(DEVICE), false)
}

fn group_keys() -> KeyList {
    let group = KeyOwner::Group(GroupAddress(common::DESTINATION));

    KeyList::default().with(GROUP_KEY, KeyKind::GroupKey, group, false).with(
        OLD_GROUP_KEY,
        KeyKind::GroupKey,
        group,
        true,
    )
}

/// The next frame of a bus that `decrypter` listens to.
fn follow(decrypter: &mut Decrypter, frame: &[u8], keys: &dyn Keys) -> Dissection {
    let opening = decrypter.open_cemi(frame, Medium::Tp1, keys);
    let dissection = Dissector::default().with_opening(opening.as_ref()).dissect_cemi(frame, Medium::Tp1);
    common::check(&dissection, frame);

    dissection
}

fn dissect(frame: &[u8], keys: &dyn Keys) -> Dissection {
    follow(&mut Decrypter::new(), frame, keys)
}

fn kinds(dissection: &Dissection) -> Vec<&FindingKind> {
    dissection.findings.iter().map(|finding| &finding.kind).collect()
}

/// A TPDU in an envelope, as an `L_Data.ind`.
fn secured(tpdu: &str, is_group: bool, key: &[u8; 16], scf: u8, sequence: u8) -> Vec<u8> {
    let tpdu = common::hex(tpdu);
    let control_2 = if is_group { 0xE0 } else { 0x60 };
    let mut message = [&[0x3C], &common::SOURCE[..], &common::DESTINATION[..], &[control_2], &tpdu[..]].concat();

    let len = message.len();
    message.resize(len + OVERHEAD, 0);
    let layout = wrap_plaintext(&mut message, len, scf, &[0, 0, 0, 0, 0, sequence]).expect("there is room for it");
    let context = SecureApduRef::parse(&message)
        .expect("the envelope is complete")
        .ccm_context(u16::from_be_bytes(common::SOURCE));

    let payload = &mut message[layout.payload_start..layout.payload_end];
    let mac = if scf & 0x10 != 0 {
        ccm::encrypt_and_mac(key, &context, scf, payload)
    } else {
        ccm::compute_mac_auth_only(key, &context, scf, payload)
    };
    message[layout.mac_start..].copy_from_slice(&mac);

    common::cemi(&message[6..], is_group)
}

/// A switch-on to 1/2/3.
fn secured_value(key: &[u8; 16], sequence: u8) -> Vec<u8> {
    secured("0081", true, key, 0x10, sequence)
}

// ================================================================================
// What a key makes readable
// ================================================================================

#[test]
fn the_examples_of_the_standard() {
    let mut decrypter = Decrypter::new();
    let shown: String = [WRITE, ANSWER, SYNC_REQUEST, SYNC_RESPONSE]
        .into_iter()
        .map(|frame| {
            let mut dissection = follow(&mut decrypter, &common::hex(frame), &tool_key());
            dissection.layers.retain(|layer| !matches!(layer.key.as_str(), "cemi" | "ldata" | "tpci"));

            format!("== {} ==\n{dissection}\n", dissection.summary.service)
        })
        .collect();

    insta::assert_snapshot!(shown);
}

#[test]
fn decrypted_octets_are_a_source_of_their_own() {
    let dissection = dissect(&common::hex(WRITE), &tool_key());

    assert_eq!(dissection.sources.len(), 2);
    assert_eq!(dissection.sources[1].kind, SourceKind::Decrypted);
    assert_eq!(dissection.sources[1].octets, common::hex("03D7053510 01 202122232425262728292A2B2C2D2E2F"));
    assert_eq!(dissection.summary.service, "A_PropertyValue_Write");
    assert!(dissection.summary.is_secured);
}

#[test]
fn a_group_value_has_its_value() {
    let dissection = dissect(&secured_value(&GROUP_KEY, 1), &group_keys());

    assert_eq!(dissection.summary.service, "A_GroupValue_Write");
    assert_eq!(dissection.summary.value, Some(Value::Short(1)));
    assert!(dissection.to_string().contains("Key: Group key of 1/2/3\n"), "{dissection}");
    assert!(dissection.findings.is_empty(), "{dissection}");
}

/// Devices have the key from before until they are loaded.
#[test]
fn a_replaced_key_is_named_as_one() {
    let dissection = dissect(&secured_value(&OLD_GROUP_KEY, 1), &group_keys());

    assert_eq!(dissection.summary.value, Some(Value::Short(1)));
    assert!(dissection.to_string().contains("Key: Group key of 1/2/3 (replaced)"), "{dissection}");
}

/// What is not encrypted can be read by everybody, and the key only tells
/// whether it is genuine.
#[test]
fn an_authenticated_telegram_is_readable_without_a_key() {
    let frame = secured("0081", true, &GROUP_KEY, 0x00, 1);

    let without = dissect_cemi(&frame, Medium::Tp1);
    common::check(&without, &frame);
    assert_eq!(without.summary.value, Some(Value::Short(1)));
    assert!(without.findings.is_empty());

    let with = dissect(&frame, &group_keys());
    assert_eq!(with.summary.value, Some(Value::Short(1)));
    assert_eq!(with.sources.len(), 1);
    assert!(with.to_string().contains("Key: Group key of 1/2/3\n"), "{with}");

    let mut altered = frame;
    altered[20] ^= 0x01;
    assert_eq!(kinds(&dissect(&altered, &group_keys())), [&FindingKind::NoKeyFits]);
}

/// The frame of a bus monitor has the same telegram in it.
#[test]
fn raw_frames_are_opened_as_well() {
    let cemi = secured_value(&GROUP_KEY, 1);
    let raw = common::tp1(&cemi[9..], true);

    let opening = Decrypter::new().open_tp1(&raw, &group_keys());
    let dissection = Dissector::default().with_opening(opening.as_ref()).dissect_tp1(&raw);
    common::check(&dissection, &raw);

    assert_eq!(dissection.summary.value, Some(Value::Short(1)));
}

/// On RF the envelope is spread over several blocks, and what was in it is a
/// third set of octets.
#[test]
fn rf_frames_are_opened_as_well() {
    let cemi = secured_value(&GROUP_KEY, 1);
    let mut frame = common::busmon(&common::rf(&cemi[9..], true));

    let opening = Decrypter::new().open_cemi(&frame, Medium::Rf, &group_keys());
    let dissection = Dissector::default().with_opening(opening.as_ref()).dissect_cemi(&frame, Medium::Rf);
    common::check(&dissection, &frame);

    assert_eq!(dissection.summary.value, Some(Value::Short(1)));
    let sources: Vec<SourceKind> = dissection.sources.iter().map(|source| source.kind).collect();
    assert_eq!(sources, [SourceKind::Frame, SourceKind::Reassembled, SourceKind::Decrypted]);

    // A wrong check octet is the fault of the radio and not of the key.
    *frame.last_mut().expect("the frame has octets") ^= 0x01;
    assert_eq!(Decrypter::new().open_cemi(&frame, Medium::Rf, &group_keys()), None);
}

/// A load tells a device its tool key. It is hidden, whichever way it is
/// printed.
#[test]
fn a_key_in_a_telegram_is_not_printed() {
    let write = "41CE0011001038010001A0A1A2A3A4A5A6A7A8A9AAABACADAEAF";
    let frame = secured(write, false, &TOOL_KEY, 0x90, 1);
    let keys = KeyList::default().with(
        TOOL_KEY,
        KeyKind::Fdsk,
        KeyOwner::Device(IndividualAddress(common::DESTINATION)),
        false,
    );

    let opening = Decrypter::new().open_cemi(&frame, Medium::Tp1, &keys);
    let dissection = Dissector::default().with_opening(opening.as_ref()).dissect_cemi(&frame, Medium::Tp1);
    let shown = dissection.to_string();

    assert_eq!(dissection.summary.service, "A_PropertyExtValue_WriteCon");
    assert!(shown.contains('•') && !shown.contains("A5 A6"), "{shown}");
    assert!(!format!("{opening:?}").contains("165"), "{opening:?}");
}

/// Whoever keeps openings can mix them up. The fields are nonsense then, and
/// still cover what they are read from.
#[test]
fn the_opening_of_another_frame_breaks_nothing() {
    let mut decrypter = Decrypter::new();
    let mut openings: Vec<_> = [WRITE, SYNC_REQUEST, SYNC_RESPONSE]
        .into_iter()
        .map(|frame| decrypter.open_cemi(&common::hex(frame), Medium::Tp1, &tool_key()))
        .collect();
    openings.push(Decrypter::new().open_cemi(&common::cemi(&[0x00, 0x81], true), Medium::Tp1, &group_keys()));
    assert!(openings.iter().all(Option::is_some));

    for tpdu in common::SERVICES.iter().flat_map(|(_, tpdus)| *tpdus) {
        let tpdu = common::hex(tpdu);
        let frame = common::cemi(&tpdu, common::is_group(&tpdu));

        for len in 0..=frame.len() {
            for opening in &openings {
                let dissector = Dissector::default().with_opening(opening.as_ref());
                common::check(&dissector.dissect_cemi(&frame[..len], Medium::Tp1), &frame[..len]);
            }
        }
    }
}

// ================================================================================
// Which key
// ================================================================================

/// A device answers with the address it has, not with the one of the project.
#[test]
fn a_device_with_another_address_is_found_by_its_key() {
    let elsewhere = KeyOwner::Device(IndividualAddress([0x11, 0x07]));
    let keys = KeyList::default().with(TOOL_KEY, KeyKind::ToolKey, elsewhere, false);

    let dissection = dissect(&common::hex(WRITE), &keys);
    assert!(dissection.to_string().contains("Key: Tool key of 1.1.7"), "{dissection}");
}

#[test]
fn without_a_right_key_there_is_a_finding() {
    let frame = common::hex(WRITE);

    assert_eq!(kinds(&dissect(&frame, &())), [&FindingKind::NoKey]);
    // Those of others do not count, as they are tried only by chance.
    assert_eq!(kinds(&dissect(&frame, &group_keys())), [&FindingKind::NoKey]);

    let other = KeyList::default().with([0xEE; 16], KeyKind::ToolKey, KeyOwner::Device(DEVICE), false);
    let dissection = dissect(&frame, &other);
    assert_eq!(kinds(&dissection), [&FindingKind::NoKeyFits]);
    assert_eq!(dissection.summary.service, "S-A_Data");
    assert_eq!(dissection.sources.len(), 1);
}

/// What damaged a frame is a finding already.
#[test]
fn a_damaged_frame_says_nothing_about_keys() {
    let frame = common::hex(WRITE);

    for len in 0..frame.len() {
        let opening = Decrypter::new().open_cemi(&frame[..len], Medium::Tp1, &tool_key());
        assert_eq!(opening, None, "with {len} octets");
    }
}

#[test]
fn a_plain_telegram_to_a_secured_group_address_is_a_finding() {
    let plain = common::cemi(&common::hex("0081"), true);

    assert_eq!(kinds(&dissect(&plain, &group_keys())), [&FindingKind::NotSecured]);
    assert!(dissect(&plain, &tool_key()).findings.is_empty());

    // Telegrams from before it was turned off can still be read.
    let turned_off = TurnedOff(group_keys());
    assert!(dissect(&plain, &turned_off).findings.is_empty());
    assert_eq!(dissect(&secured_value(&GROUP_KEY, 1), &turned_off).summary.value, Some(Value::Short(1)));
}

// ================================================================================
// What takes the telegrams before
// ================================================================================

#[test]
fn the_answer_to_a_synchronisation_takes_its_request() {
    let (request, response) = (common::hex(SYNC_REQUEST), common::hex(SYNC_RESPONSE));

    assert_eq!(kinds(&dissect(&response, &tool_key())), [&FindingKind::SyncRequestUnseen]);

    // One that comes in between does not matter, nor does a repetition.
    let mut decrypter = Decrypter::new();
    for frame in [&request, &common::hex(WRITE), &response, &response] {
        let dissection = follow(&mut decrypter, frame, &tool_key());
        assert!(dissection.findings.is_empty(), "{dissection}");
    }
}

/// A synchronisation by broadcast names the device by its serial number.
#[test]
fn a_broadcast_synchronisation_is_opened_by_the_serial_number() {
    let context =
        ccm::CcmContext { seq_nr: [0, 0, 0, 0, 0, 1], src: 0x1105, dst: 0, addr_type: 0x80, tpci_apci: 0x03F1 };
    let mut challenge = [7; 6];
    let mac = ccm::encrypt_and_mac_sync_req(&TOOL_KEY, &context, 0x9A, &SERIAL, &mut challenge);
    let request = [&common::hex("2900 30E0 1105 0000 18 03F1 9A 000000000001")[..], &SERIAL, &challenge, &mac].concat();

    let mut numbers = [0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 9];
    let mac = ccm::encrypt_and_mac_sync_res(&TOOL_KEY, &[0; 6], 0xFFFF, 0, 0x80, 0x03F1, 0x9B, &mut numbers);
    // A random number of zero leaves the challenge as it is.
    let response = [&common::hex("2900 30E0 FFFF 0000 18 03F1 9B 070707070707")[..], &numbers, &mac].concat();

    let keys = KeyList::default().with(TOOL_KEY, KeyKind::Fdsk, KeyOwner::SerialNumber(SERIAL), false);
    let mut decrypter = Decrypter::new();

    let asked = follow(&mut decrypter, &request, &keys).to_string();
    assert!(asked.contains("Key: FDSK of 00FA12345678"), "{asked}");
    let answered = follow(&mut decrypter, &response, &keys).to_string();
    assert!(answered.contains("Sequence number it expects next: 9"), "{answered}");
}

#[test]
fn an_old_sequence_number_is_a_finding() {
    let mut decrypter = Decrypter::new();
    let mut findings = |frame: &[u8]| {
        let dissection = follow(&mut decrypter, frame, &group_keys());
        assert_eq!(dissection.summary.service, "A_GroupValue_Write", "it is shown all the same");

        dissection.findings.into_iter().map(|finding| finding.kind).collect::<Vec<_>>()
    };
    let old = |highest| vec![FindingKind::OldSequenceNumber { highest }];

    assert_eq!(findings(&secured_value(&GROUP_KEY, 5)), []);
    // Repeated, as nobody acknowledged it.
    assert_eq!(findings(&secured_value(&GROUP_KEY, 5)), []);
    // The same number for something else.
    assert_eq!(findings(&secured("0080", true, &GROUP_KEY, 0x10, 5)), old(5));
    assert_eq!(findings(&secured_value(&GROUP_KEY, 3)), old(5));
    assert_eq!(findings(&secured_value(&GROUP_KEY, 6)), []);
    // A sender has one counter for all of its group keys.
    assert_eq!(findings(&secured_value(&OLD_GROUP_KEY, 5)), old(6));
}

// ================================================================================
// Sent again
// ================================================================================

/// The draft is the service in the envelope, without the security. Whoever
/// sends it has to secure it again, or to say that it is plain.
#[test]
fn an_opened_telegram_becomes_a_plain_draft() {
    let dissection = dissect(&secured_value(&GROUP_KEY, 1), &group_keys());
    let draft = Draft::of(&dissection).expect("the service was opened");

    assert_eq!(draft.form.service, "A_GroupValue_Write");
    assert_eq!(draft.envelope.recipient, Recipient::Group(GroupAddress(common::DESTINATION)));
    let message = draft.message().expect("the telegram was complete");
    assert_eq!(message[9..], [0x00, 0x81]);

    let closed = dissect(&secured_value(&GROUP_KEY, 1), &KeyList::default());
    assert_eq!(Draft::of(&closed), None);
}
