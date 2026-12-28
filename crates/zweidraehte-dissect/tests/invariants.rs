//! What holds for every frame, however broken it is.

mod common;

use std::collections::{HashMap, HashSet};

use common::{all_fields, check};
use quickcheck::TestResult;
use quickcheck_macros::quickcheck;
use zweidraehte_dissect::{Destination, Dissection, Medium, dissect_cemi, dissect_tp1};
use zweidraehte_proto::encoding::cemi::cemi_to_knx_message;
use zweidraehte_proto::messages::knx::{ApciCode, decode_apci_code};

// ================================================================================
// The checks
// ================================================================================

fn check_cemi(frame: &[u8]) -> Dissection {
    let mut dissection = dissect_cemi(frame, Medium::Tp1);
    check(&dissection, frame);

    // The medium matters for raw frames only.
    if matches!(frame.first(), Some(0x10 | 0x2B | 0x2D | 0x2F)) {
        dissection = dissect_cemi(frame, Medium::Rf);
        check(&dissection, frame);
    }

    dissection
}

fn check_tp1(frame: &[u8]) -> Dissection {
    let dissection = dissect_tp1(frame);
    check(&dissection, frame);
    dissection
}

// ================================================================================
// Frames
// ================================================================================

/// Every APCI with every length, in both encodings and for both kinds of
/// addresses. The octets differ from each other, so that a field at a wrong
/// position has a wrong value.
#[test]
fn every_service_with_every_length_is_covered() {
    for apci in 0..=0x03FFu16 {
        for len in 0..=28 {
            for seed in [0x00u8, 0x01, 0x5B, 0xFF] {
                let step = if matches!(seed, 0x5B) { 37 } else { 0 };
                let mut tpdu = apci.to_be_bytes().to_vec();
                tpdu.extend((0..len).map(|index: u8| seed.wrapping_add(index.wrapping_mul(step))));

                let is_group = len % 2 == 0;
                check_cemi(&common::cemi(&tpdu, is_group));
                check_tp1(&common::tp1(&tpdu, is_group));
            }
        }
    }
}

#[test]
fn every_message_code_is_covered() {
    for code in 0..=u8::MAX {
        for len in 0..=24u8 {
            for seed in [0x00u8, 0x01, 0x5B] {
                let mut frame = vec![code];
                frame.extend((0..len).map(|index| if index == 0 { 0 } else { seed.wrapping_mul(index) }));

                check_cemi(&frame);
            }
        }
    }
}

/// Every type of additional information with every length.
#[test]
fn every_additional_information_is_covered() {
    for info_type in 0..=u8::MAX {
        for len in 0..=10u8 {
            let mut frame = vec![0x29, len + 2, info_type, len];
            frame.extend((0..len).map(|index| 0x5Bu8.wrapping_mul(index + 1)));
            frame.extend(&common::cemi(&[0x00, 0x81], true)[2..]);

            check_cemi(&frame);
        }
    }
}

#[quickcheck]
fn random_octets_are_covered(octets: Vec<u8>) {
    check_cemi(&octets);
    check_tp1(&octets);
}

/// Frames that were right until something happened to them.
#[quickcheck]
fn altered_frames_are_covered(service: usize, changes: Vec<(usize, u8)>, cut: usize, surplus: Vec<u8>) {
    let tpdus: Vec<_> = common::SERVICES.iter().flat_map(|(_, tpdus)| tpdus.iter()).collect();
    let tpdu = common::hex(tpdus[service % tpdus.len()]);
    let is_group = common::is_group(&tpdu);

    for (is_cemi, mut frame) in [(true, common::cemi(&tpdu, is_group)), (false, common::tp1(&tpdu, is_group))] {
        for &(at, octet) in &changes {
            let at = at % frame.len();
            frame[at] = octet;
        }
        // Every other frame keeps its length.
        if cut.is_multiple_of(2) {
            frame.truncate(cut / 2 % (frame.len() + 1));
        }
        frame.extend(&surplus);

        if is_cemi {
            check_cemi(&frame)
        } else {
            check_tp1(&frame)
        };
    }
}

// ================================================================================
// Agreement with the stack
// ================================================================================

/// What the stack takes for a telegram is the same telegram here.
#[quickcheck]
fn accepted_frames_are_read_as_the_stack_reads_them(
    control: (u8, u8),
    addresses: (u16, u16),
    data: Vec<u8>,
) -> TestResult {
    let mut frame = vec![0x29, 0x00, control.0, control.1];
    frame.extend(addresses.0.to_be_bytes());
    frame.extend(addresses.1.to_be_bytes());
    let Some(length) = data.len().checked_sub(1).and_then(|len| u8::try_from(len).ok()) else {
        return TestResult::discard();
    };
    frame.push(length);
    // A data telegram, whatever comes after the first octet.
    frame.push(data[0] & 0x03);
    frame.extend(&data[1..]);

    let dissection = check_cemi(&frame);
    let Ok(message) = cemi_to_knx_message(frame) else { return TestResult::discard() };

    let source = dissection.summary.source.expect("a telegram has a source");
    assert_eq!(source.as_bytes(), &message[1..3]);
    match dissection.summary.destination.expect("a telegram has a destination") {
        Destination::Individual(address) => assert_eq!(address.as_bytes(), &message[3..5]),
        Destination::Group(address) => assert_eq!(address.as_bytes(), &message[3..5]),
        Destination::Broadcast | Destination::SystemBroadcast => assert_eq!(message[3..5], [0, 0]),
        Destination::Zone(address) => assert_eq!(address.to_be_bytes(), message[3..5]),
        other => panic!("L_Data is not for {other:?}"),
    }
    let is_plain = |code: &ApciCode| {
        !matches!(
            code,
            ApciCode::Other(_) | ApciCode::Restart | ApciCode::SecureService | ApciCode::NetworkParameterInfoReport
        )
    };
    if let Some(code) = decode_apci_code(&message).filter(is_plain) {
        assert_eq!(dissection.summary.service, code.to_string());
    }

    TestResult::passed()
}

// ================================================================================
// Names
// ================================================================================

/// A front end refers to fields by their key and shows the label for it.
#[test]
fn a_key_has_one_label() {
    let mut labels: HashMap<_, HashSet<_>> = HashMap::new();

    for (_, tpdus) in common::SERVICES {
        for tpdu in *tpdus {
            let tpdu = common::hex(tpdu);
            let is_group = common::is_group(&tpdu);

            for dissection in [check_cemi(&common::cemi(&tpdu, is_group)), check_tp1(&common::tp1(&tpdu, is_group))] {
                for field in all_fields(&dissection) {
                    labels.entry(field.key).or_default().insert(field.label.clone());
                }
            }
        }
    }

    // What is in these depends on the request that they are the answer to.
    const WITH_MORE: [&str; 2] = ["parameter.test_info", "secure.payload"];
    for (key, labels) in labels {
        assert!(labels.len() == 1 || WITH_MORE.contains(&key.as_str()), "{key} is called {labels:?}");
    }
}

/// Each service that `proto` has a code for is among the snapshots.
#[test]
fn every_known_service_has_a_snapshot() {
    let shown: Vec<ApciCode> = common::SERVICES
        .iter()
        .flat_map(|(_, tpdus)| tpdus.iter())
        .filter_map(|tpdu| code_of(&common::hex(tpdu)))
        .collect();

    let missing: Vec<ApciCode> = (0..=0x03FFu16)
        .filter_map(|apci| code_of(&apci.to_be_bytes()))
        .filter(|code| !matches!(code, ApciCode::Other(_) | ApciCode::Escape | ApciCode::Empty | ApciCode::UserMessage))
        .filter(|code| !shown.contains(code))
        .collect();

    assert!(missing.is_empty(), "{missing:?}");
}

fn code_of(tpdu: &[u8]) -> Option<ApciCode> {
    let mut message = vec![0; 6];
    message.extend(tpdu);

    decode_apci_code(&message)
}
