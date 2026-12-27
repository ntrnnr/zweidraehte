//! How the services, and the frames around them, are shown.

mod common;

use std::fmt::Write;

use zweidraehte_dissect::{Dissection, FindingKind, Medium, Severity, dissect_cemi, dissect_tp1};

/// The application layer alone. What is around it is the same everywhere.
#[test]
fn services() {
    for (name, tpdus) in common::SERVICES {
        let mut shown = String::new();

        for tpdu in *tpdus {
            let tpdu = common::hex(tpdu);
            let mut dissection = dissect_cemi(&common::cemi(&tpdu, common::is_group(&tpdu)), Medium::Tp1);
            dissection.layers.retain(|layer| !matches!(layer.key.as_str(), "cemi" | "ldata"));

            writeln!(shown, "== {} ==\n{dissection}", dissection.summary.service).expect("a string takes all text");
        }

        insta::assert_snapshot!(*name, shown);
    }
}

#[test]
fn cemi_frames() {
    let frames = [
        ("request", "11 00 BC E0 0000 0A03 01 00 81"),
        ("negative confirmation", "2E 00 BD E0 1105 0A03 01 00 81"),
        ("broadcast", "29 00 B0 E0 1105 0000 01 01 00"),
        ("system broadcast", "29 00 A0 E0 1105 0000 01 03 E1"),
        ("RF", "29 0A 02 08 1A 00FA12345678 03 BC E0 1105 0A03 01 00 81"),
        ("bus monitor", "2B 07 03 01 05 04 02 1234 BC 1105 0A03 E1 00 81 3E"),
        ("bus monitor, acknowledgement", "2B 03 03 01 06 CC"),
        ("bus monitor, frames lost", "2B 03 03 01 0E CC"),
        ("poll", "25 00 F1 00 1105 0A03 02 11 FE"),
        ("poll, not sent", "25 00 F0 00 1105 0A03 02 FE FE"),
        ("transport layer", "41 00 000000000000 05 03 D5 00 0B 10 01"),
        ("property read", "FC 0000 01 0B 10 01"),
        ("property read, refused", "FB 0000 01 0B 00 01 07"),
        ("property written", "F6 0000 01 34 10 01 03"),
        ("reset", "F1"),
        ("cut off", "29 00 BC E0 1105 0A03 03 00 80 0C"),
        ("too long", "29 00 BC E0 1105 0A03 01 00 81 00"),
    ];
    let shown: String = frames
        .iter()
        .map(|(name, frame)| format!("== {name} ==\n{}\n", dissect_cemi(&common::hex(frame), Medium::Tp1)))
        .collect();

    insta::assert_snapshot!(shown);
}

#[test]
fn tp1_frames() {
    let frames = [
        ("standard", common::tp1(&[0x00, 0x81], true)),
        ("extended", common::tp1(&common::hex("43D6000B1001000102030405060708090A0B0C"), false)),
        ("wrong check octet", common::hex("BC 1105 0A03 E1 00 81 00")),
        ("cut off", common::hex("BC 1105 0A03 E3 00 80")),
        ("ACK", vec![0xCC]),
        ("NAK", vec![0x0C]),
        ("BUSY", vec![0xC0]),
        ("poll", common::hex("F0 1105 0A03 03 11 11 FE 22")),
        ("not a frame", vec![0x55, 0x01]),
    ];
    let shown: String = frames.iter().map(|(name, frame)| format!("== {name} ==\n{}\n", dissect_tp1(frame))).collect();

    insta::assert_snapshot!(shown);
}

/// What is left of a value must not pass for one.
#[test]
fn a_frame_that_is_cut_off_has_no_value() {
    let tpdu = common::hex("00800C1A");
    let dissect_cemi = |frame: &[u8]| dissect_cemi(frame, Medium::Tp1);

    check_cut_off(&common::cemi(&tpdu, true), dissect_cemi);
    check_cut_off(&common::tp1(&tpdu, true), dissect_tp1);
}

fn check_cut_off(frame: &[u8], dissect: impl Fn(&[u8]) -> Dissection) {
    assert!(dissect(frame).summary.value.is_some());

    for len in 0..frame.len() {
        let dissection = dissect(&frame[..len]);
        assert_eq!(dissection.summary.value, None, "{dissection}");
        assert!(dissection.findings.iter().any(|finding| finding.kind == FindingKind::CutOff), "{dissection}");
    }
}

/// Keys are neither printed as a value nor as bits.
#[test]
fn keys_are_not_printed() {
    for (tpdu, key) in [
        ("43D10011223344", "11 22 33 44"),
        ("43D30211223344", "11 22 33 44"),
        ("41CE0011001038010001000102030405060708090A0B0C0D0E0F", "0A 0B 0C"),
        ("03EE00FA12345678E000170C01000102030405060708090A0B0C0D0E0F", "0A 0B 0C"),
    ] {
        let tpdu = common::hex(tpdu);
        let shown = dissect_cemi(&common::cemi(&tpdu, common::is_group(&tpdu)), Medium::Tp1).to_string();

        assert!(shown.contains('•'), "{shown}");
        assert!(!shown.contains(key) && !shown.contains("11223344"), "{shown}");
    }
}

#[test]
fn right_frames_have_no_errors() {
    for tpdu in ["0081", "00800C1A", "43D6000B100100FA12345678", "80"] {
        let tpdu = common::hex(tpdu);

        for dissection in [
            dissect_cemi(&common::cemi(&tpdu, common::is_group(&tpdu)), Medium::Tp1),
            dissect_tp1(&common::tp1(&tpdu, common::is_group(&tpdu))),
        ] {
            assert!(dissection.findings.iter().all(|finding| finding.kind.severity() != Severity::Error));
            assert!(dissection.findings.is_empty(), "{dissection}");
        }
    }
}
