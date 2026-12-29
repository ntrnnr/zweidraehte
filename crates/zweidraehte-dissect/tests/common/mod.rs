//! Frames to take apart. Each test binary uses a part of them.
#![allow(dead_code)]

use zweidraehte_dissect::{BitRange, Dissection, Field, FieldValue};
use zweidraehte_proto::encoding::rf::{BLOCK_LEN, BLOCK1_LEN, block_crc};
use zweidraehte_proto::encoding::tp1::calculate_tp1_checksum;

pub const SOURCE: [u8; 2] = [0x11, 0x05];
/// An individual address or the group address 1/2/3, as the address type says.
pub const DESTINATION: [u8; 2] = [0x0A, 0x03];

const GROUP: u8 = 0xE0;
const INDIVIDUAL: u8 = 0x60;

/// Octets from hexadecimal digits, with or without spaces.
pub fn hex(digits: &str) -> Vec<u8> {
    let digits: Vec<u8> = digits.chars().filter_map(|c| c.to_digit(16)).map(|digit| digit as u8).collect();
    assert!(digits.len().is_multiple_of(2), "an octet has two digits");

    digits.chunks(2).map(|pair| pair[0] << 4 | pair[1]).collect()
}

/// An `L_Data.ind` with a TPDU.
pub fn cemi(tpdu: &[u8], is_group: bool) -> Vec<u8> {
    let control_1 = if tpdu.len() > 16 { 0x3C } else { 0xBC };
    let control_2 = if is_group { GROUP } else { INDIVIDUAL };

    let mut frame = vec![0x29, 0x00, control_1, control_2];
    frame.extend(SOURCE);
    frame.extend(DESTINATION);
    frame.push(length(tpdu));
    frame.extend(tpdu);
    frame
}

/// A TP1 frame with a TPDU, as long as it has to be.
pub fn tp1(tpdu: &[u8], is_group: bool) -> Vec<u8> {
    let control_2 = if is_group { GROUP } else { INDIVIDUAL };

    let mut frame = if tpdu.len() > 16 { vec![0x3C, control_2] } else { vec![0xBC] };
    let is_extended = frame.len() == 2;
    frame.extend(SOURCE);
    frame.extend(DESTINATION);
    frame.push(if is_extended { length(tpdu) } else { control_2 | length(tpdu) });
    frame.extend(tpdu);
    frame.push(calculate_tp1_checksum(&frame));
    frame
}

/// The same frame on PL110, with `domain` as the low octet of the domain
/// address.
pub fn pl110(tpdu: &[u8], is_group: bool, domain: u8) -> Vec<u8> {
    let mut frame = tp1(tpdu, is_group);
    frame.push(domain);
    frame
}

/// An RF frame with a TPDU, from a sender with a domain address.
pub fn rf(tpdu: &[u8], is_group: bool) -> Vec<u8> {
    let lpci = if is_group { 0xE3 } else { 0x63 };
    let length = u8::try_from(BLOCK1_LEN - 1 + 6 + tpdu.len()).expect("the tests stay below the longest frame");

    let mut telegram = vec![length, 0x44, 0xFF, 0x02, 0x00, 0xFA, 0xB6, 0xAB, 0xB2, 0x86, 0x00];
    telegram.extend(SOURCE);
    telegram.extend(DESTINATION);
    telegram.push(lpci);
    telegram.extend(tpdu);
    rf_blocks(&telegram)
}

/// Adds the check octets to an RF telegram.
pub fn rf_blocks(telegram: &[u8]) -> Vec<u8> {
    let (first, rest) = telegram.split_at(BLOCK1_LEN);

    std::iter::once(first)
        .chain(rest.chunks(BLOCK_LEN))
        .flat_map(|block| [block, &block_crc(block).to_be_bytes()].concat())
        .collect()
}

/// An `L_Busmon.ind` with a raw frame.
pub fn busmon(raw: &[u8]) -> Vec<u8> {
    [&[0x2B, 0x00], raw].concat()
}

/// Counts from the octet after the TPCI.
fn length(tpdu: &[u8]) -> u8 {
    u8::try_from(tpdu.len().saturating_sub(1)).expect("the tests stay below the longest frame")
}

/// One or more telegrams for each service, as TPDUs: transport layer octet,
/// then the rest of the APCI and the data.
pub const SERVICES: &[(&str, &[&str])] = &[
    // Group values: short, and with octets of its own.
    ("group_value", &["0000", "0041", "0081", "00800C1A"]),
    ("individual_address", &["00C01107", "0100", "0140"]),
    ("individual_address_serial_number", &[
        "03DC00FA12345678",
        "03DD00FA1234567800000000",
        "03DE00FA12345678110700000000",
    ]),
    ("domain_address", &["03E0ABCD", "03E1", "03E2ABCD"]),
    ("domain_address_serial_number", &[
        "03EC00FA12345678",
        "03ED00FA12345678ABCD",
        "03EE00FA12345678ABCD",
        // The backbone key of KNX IP Secure.
        "03EE00FA12345678E000170C01000102030405060708090A0B0C0D0E0F",
    ]),
    ("domain_address_selective", &[
        "03E3002A1105FE",
        "03E30100FA0000000000FA0000FFFF00",
        // A type that is not defined.
        "03E3020102",
    ]),
    ("device_descriptor", &["4300", "434007B0", "43420001020304050607080910111213", "437F"]),
    ("adc", &["418401", "41C401012C"]),
    ("restart", &["4380", "43810200", "43A1000005", "43A1020000"]),
    ("user_manufacturer_info", &["42C5", "42C6FA1234"]),
    ("access_protection", &["43D10011223344", "43D203", "43D30211223344", "43D402", "43D4FF"]),
    ("memory", &["42034000", "42434000010203", "42404000", "42834000010203", "42834000010203FF"]),
    // Load controls of a System 7 device: start loading, and a data segment.
    ("memory_load_control", &["428B01041100000000000000000000", "428B010423000040000100FF030000"]),
    ("user_memory", &["42C0134000", "42C1124000AABB", "42C1004000", "42C2124000AABB"]),
    ("memory_bit", &["43D0024000F0F00F01", "42C4024000F0F00F01"]),
    ("memory_extended", &[
        "41FB02123456AABB",
        "41FC00123456",
        "41FC011234561D0F",
        "41FD02123456",
        "41FE00123456AABB",
        "41FEF1123456",
    ]),
    ("coupler", &[
        "43C0",
        "43C1024000",
        "43C2024000AABB",
        "43C3024000AABB",
        "43C8024000",
        "43C9024000AABB",
        "43CA024000AABB",
    ]),
    ("property_value", &[
        "43D5000B1001",
        "43D6000B100100FA12345678",
        // Current number of elements, the type of an object, a refusal.
        "43D6011710000040",
        "43D6010110010009",
        "43D600FF0001",
        "43D7000E100101",
    ]),
    ("property_load_control", &[
        // Start loading, and what it leads to.
        "43D70105100101000000000000000000",
        "43D60105100102",
        // Absolute data, task, pointers, both controls, relative data.
        "43D701051001030040000100FF030000",
        "43D703051001030240000100FA123405",
        "43D70305100103034000410042000000",
        "43D70305100103044000020000000000",
        "43D70305100103054000410042004300",
        "43D701051001030B0000010001FF0000",
        "43D70306100101000000000000000000",
        "43D60306100101",
    ]),
    ("property_description", &["43D8000B00", "43D9000B010500013F", "43D900FF00000000 00"]),
    ("property_ext", &[
        "41CC000000100B010001",
        "41CD000000100B01000100FA12345678",
        "41CD000000100B000001F8",
        "41CE000000100E01000101",
        "41CF000000100E01000100",
        "41D0000000100E01000101",
        "41D1000000100E01000101",
        // The tool key of the security interface object.
        "41CE0011001038010001000102030405060708090A0B0C0D0E0F",
    ]),
    ("property_ext_description", &["41D2000000100B0000", "41D3000000100B0000000700010500013F"]),
    ("function_property", &["42C703340001", "42C803340001", "42C903340000", "42C90334"]),
    // The last two are the diagnostics of the group objects.
    ("function_property_ext", &[
        "41D4001100103300010203",
        "41D500110010330001",
        "41D60011001033000001",
        "41D6000900104220010000",
        "41D60009001042A101",
    ]),
    ("network_parameter", &["03DA000B4600", "03DB000B4600FF", "03E4000B4601"]),
    ("system_network_parameter", &["01C8000000B001", "01C9000000B00100FA12345678", "01CA001303C0012C"]),
    // The answers: two links, and a refusal.
    ("group_links", &["03E50701", "03E607210A032506", "03E60700", "03E707010A03", "03E707020A03"]),
    ("secure", &[
        "03F110000000000001 0102030405 AABBCCDD",
        "03F100000000000001 008101 AABBCCDD",
        "03F192000000000001 00FA12345678 010203040506 AABBCCDD",
        "03F193010203040506 0102030405060708090A0B0C AABBCCDD",
        // Reserved algorithm.
        "03F130000000000001 AABBCCDD",
    ]),
    ("transport", &["80", "81", "C6", "C7", "8000"]),
    ("without_parser", &["03CD", "03CF01", "03FF01"]),
];

/// Whether the services are ones for groups and broadcasts.
pub fn is_group(tpdu: &[u8]) -> bool {
    tpdu[0] & 0xFC == 0
}

// ================================================================================
// What holds for every dissection
// ================================================================================

fn bits_of(octets: &[u8], at: BitRange) -> u64 {
    (at.start..at.end()).fold(0, |value, bit| value << 1 | u64::from(octets[bit / 8] >> (7 - bit % 8) & 1))
}

pub fn all_fields(dissection: &Dissection) -> impl Iterator<Item = &Field> {
    dissection.layers.iter().flat_map(Field::descendants)
}

/// The innermost fields cover the frame and what was decrypted, each has the value that its bits
/// have, and a group spans what is in it.
pub fn check(dissection: &Dissection, frame: &[u8]) {
    assert_eq!(dissection.sources[0].octets, frame);
    let mut next = vec![0; dissection.sources.len()];

    for field in all_fields(dissection) {
        let Some(at) = field.at else {
            assert!(field.children.iter().all(|child| child.at.is_none()), "{} has no position", field.key);
            continue;
        };
        let octets_of_source = &dissection.sources[at.source].octets;

        // Something derived, such as the name of a key, has no position.
        let children: Vec<BitRange> = field.children.iter().filter_map(|child| child.at).collect();
        if let (Some(first), Some(last)) = (children.first(), children.last()) {
            assert!(children.iter().all(|child| child.source == at.source));
            assert_eq!((at.start, at.end()), (first.start, last.end()), "{} spans its children", field.key);
            continue;
        }

        assert_eq!(at.start, next[at.source], "{} follows the field before it in {frame:02X?}", field.key);
        next[at.source] = at.end();

        match &field.value {
            FieldValue::Number(value)
            | FieldValue::Hex(value)
            | FieldValue::Named { code: value, .. }
            | FieldValue::NamedHex { code: value, .. } => {
                assert_eq!(*value, bits_of(octets_of_source, at), "{} in {frame:02X?}", field.key);
            }
            FieldValue::Individual(address) => assert_eq!(address.as_bytes(), &octets_of_source[at.octets()]),
            FieldValue::Group(address) => assert_eq!(address.as_bytes(), &octets_of_source[at.octets()]),
            FieldValue::Octets(octets) => {
                assert!(at.is_whole_octets());
                assert_eq!(octets, &octets_of_source[at.octets()], "{}", field.key);
            }
            other => panic!("{} has nothing below it, and the value {other:?}", field.key),
        }
    }

    for (source, next) in dissection.sources.iter().zip(next) {
        assert_eq!(next, source.octets.len() * 8, "all of {:02X?} is covered", source.octets);
    }

    for at in dissection.findings.iter().filter_map(|finding| finding.at) {
        assert!(at.end() <= dissection.sources[at.source].octets.len() * 8);
    }

    // Printing slices the frame at the positions.
    let _ = dissection.to_string();
}
