//! What is composed is what the dissection finds.

mod common;

use std::collections::HashSet;

use common::{all_fields, check, hex};
use quickcheck::{Arbitrary, Gen};
use quickcheck_macros::quickcheck;
use zweidraehte_dissect::compose::{
    CommunicationMode, ComposeError, Draft, Envelope, FORMS, Form, Input, InputKind, InputProblem, InputValue, Lengths,
    Recipient,
};
use zweidraehte_dissect::{Dissection, Field, FieldValue, FindingKind, Medium, dissect_cemi, dissect_tp1};
use zweidraehte_proto::address::{GroupAddress, IndividualAddress};
use zweidraehte_proto::messages::knx::{ApciCode, Priority, decode_apci_code};

// ================================================================================
// Any draft
// ================================================================================

#[derive(Debug, Clone)]
struct Filled(Draft);

impl Arbitrary for Filled {
    fn arbitrary(g: &mut Gen) -> Self {
        let forms: Vec<&'static Form> = FORMS.iter().collect();

        Self(fill(g.choose(&forms).expect("there are forms"), g))
    }
}

fn individual(g: &mut Gen) -> IndividualAddress {
    IndividualAddress(u16::arbitrary(g).to_be_bytes())
}

/// Not 0/0/0, which is the address of a broadcast.
fn group(g: &mut Gen) -> GroupAddress {
    GroupAddress(u16::arbitrary(g).max(1).to_be_bytes())
}

fn fill(form: &'static Form, g: &mut Gen) -> Draft {
    let mut draft = Draft::new(form);

    let mut mask_len = None;
    for (input, value) in draft.values_mut() {
        *value = any_value(input, g);
        // Without elements, it would be the refusal, which has a form of its own.
        if form.variant == Some("Value") && input.key.as_str() == "property.count" && *value == InputValue::Number(0) {
            *value = InputValue::Number(1);
        }
        // Both masks have the same length.
        if let ("memory.and" | "memory.xor", InputValue::Octets(octets)) = (input.key.as_str(), value) {
            octets.resize(*mask_len.get_or_insert(octets.len()), 0x5B);
        }
    }

    if let Some(&mode) = g.choose(form.modes) {
        let mut envelope = Envelope::new(mode);
        envelope.source = individual(g);
        envelope.priority =
            *g.choose(&[Priority::System, Priority::High, Priority::Alarm, Priority::Low]).expect("there are four");
        envelope.hop_count = u8::arbitrary(g) % 8;
        envelope.recipient = match mode {
            CommunicationMode::Group => Recipient::Group(group(g)),
            CommunicationMode::Individual => Recipient::Individual(individual(g)),
            CommunicationMode::Connected => {
                // A control telegram does not have the number of its envelope.
                let sequence = if form.service.starts_with("T_") { 0 } else { u8::arbitrary(g) % 16 };
                Recipient::Connected { address: individual(g), sequence }
            }
            _ => envelope.recipient,
        };
        draft.envelope = envelope;
    }

    draft
}

fn any_value(input: &Input, g: &mut Gen) -> InputValue {
    match input.kind {
        InputKind::Number { .. } | InputKind::Hex { .. } | InputKind::Choice(_) => {
            let max = input.kind.max().expect("a number has a highest one");
            // The largest one shows whether all bits get into the telegram.
            InputValue::Number(if bool::arbitrary(g) { u64::arbitrary(g) % (max + 1) } else { max })
        }
        InputKind::Individual => InputValue::Individual(individual(g)),
        InputKind::Group => InputValue::Group(group(g)),
        InputKind::Groups { max } => {
            InputValue::Groups((0..usize::arbitrary(g) % (max + 1)).map(|_| group(g)).collect())
        }
        InputKind::Octets(lengths) => {
            let len = match lengths {
                Lengths::Between(min, max) => min + usize::arbitrary(g) % (max.min(60) - min + 1),
                Lengths::OneOf(lengths) => *g.choose(lengths).expect("one of them is allowed"),
                other => panic!("{other:?} is new"),
            };
            InputValue::Octets((0..len).map(|_| u8::arbitrary(g)).collect())
        }
        other => panic!("{other:?} is new"),
    }
}

// ================================================================================
// The way there and back
// ================================================================================

/// Findings about the values, which are up to the user. All others would be
/// about how the telegram was put together.
fn is_about_a_value(kind: &FindingKind, form: &Form) -> bool {
    match kind {
        FindingKind::Refused | FindingKind::UndefinedValue => true,
        // The contents of these are not in the standard.
        FindingKind::NotUnderstood => form.service.starts_with("A_RouterStatus"),
        _ => false,
    }
}

/// The data of these properties is a control record, and has a layout of its
/// own that random data does not have.
fn is_control_record(draft: &Draft) -> bool {
    draft
        .inputs()
        .any(|(input, value)| input.key.as_str() == "property.id" && matches!(value, InputValue::Number(5 | 6)))
}

fn is_shown(field: &Field, value: &InputValue) -> bool {
    match (&field.value, value) {
        (
            FieldValue::Number(shown)
            | FieldValue::Hex(shown)
            | FieldValue::Named { code: shown, .. }
            | FieldValue::NamedHex { code: shown, .. },
            InputValue::Number(value),
        ) => shown == value,
        (FieldValue::Individual(shown), InputValue::Individual(value)) => shown == value,
        (FieldValue::Group(shown), InputValue::Group(value)) => shown == value,
        (FieldValue::Group(shown), InputValue::Groups(values)) => values.contains(shown),
        (FieldValue::Octets(shown), InputValue::Octets(value)) => shown == value,
        _ => false,
    }
}

fn check_draft(draft: &Draft) -> Dissection {
    let message = draft.message().expect("the values are allowed");
    let dissection = dissect_cemi(&message, Medium::Tp1);
    check(&dissection, &message);
    assert_eq!(dissection.summary.service, draft.form.service);

    if !is_control_record(draft) {
        for finding in &dissection.findings {
            assert!(is_about_a_value(&finding.kind, draft.form), "{draft:?}\n{dissection}");
        }
    }

    // Every input is a field with the same name and the same value. Data can
    // be shown as what it means instead.
    for (input, value) in draft.inputs() {
        let mut fields = all_fields(&dissection).filter(|field| field.key == input.key).peekable();
        let is_data = matches!(input.kind, InputKind::Octets(_) | InputKind::Groups { .. });
        assert!(is_data || fields.peek().is_some(), "{} is missing in\n{dissection}", input.key);

        for field in fields {
            assert_eq!(field.label, input.label, "{}", input.key);
            assert_eq!(field.is_secret, input.is_secret, "{}", input.key);
            assert!(is_shown(field, value), "{} is not {value:?} in\n{dissection}", input.key);
        }
    }

    dissection
}

#[quickcheck]
fn a_draft_is_dissected_into_its_values(Filled(draft): Filled) {
    check_draft(&draft);
}

/// The one above picks the forms at random, and can miss some.
#[test]
fn every_form_is_dissected_into_its_values() {
    let mut g = Gen::new(64);

    for form in FORMS {
        for _ in 0..50 {
            let draft = fill(form, &mut g);
            let dissection = check_draft(&draft);

            let again = Draft::of(&dissection).unwrap_or_else(|| panic!("{draft:?} is found again in\n{dissection}"));
            assert_eq!(again.message(), draft.message());
            // Which of two forms of a service it was can be up to the data: a
            // value of its own octets may as well be some that say nothing.
            if again.form == draft.form {
                assert_eq!(again, draft);
            } else {
                assert_eq!(again.form.service, draft.form.service);
            }
        }
    }
}

// ================================================================================
// The table
// ================================================================================

/// Each service that `proto` has a code for can be sent.
#[test]
fn every_known_service_has_a_form() {
    let composed: Vec<u16> = FORMS
        .iter()
        .filter(|form| !form.is_local() && form.service.starts_with("A_"))
        .map(|form| {
            let message = fill(form, &mut Gen::new(8)).message().expect("the values are allowed");
            u16::from_be_bytes([message[9], message[10]]) & 0x03FF
        })
        .collect();
    let composed: Vec<ApciCode> = composed.into_iter().map(ApciCode::from_wire10).collect();

    for apci in 0..=0x03FFu16 {
        let [high, low] = apci.to_be_bytes();
        let code = decode_apci_code(&[0, 0, 0, 0, 0, 0, high, low]).expect("the APCI is complete");
        let is_left_out = matches!(
            code,
            ApciCode::Other(_)
                | ApciCode::Escape
                | ApciCode::Empty
                | ApciCode::UserMessage
                // Made from another service with a key.
                | ApciCode::SecureService
        );
        assert!(is_left_out || composed.contains(&code), "{code} has no form");
    }
}

#[test]
fn forms_of_a_service_have_different_names() {
    let mut names = HashSet::new();

    for form in FORMS {
        assert!(names.insert((form.service, form.variant)), "{} {:?}", form.service, form.variant);
        assert_eq!(form.modes.is_empty(), form.is_local(), "{}", form.service);

        let variants = FORMS.iter().filter(|other| other.service == form.service).count();
        assert_eq!(form.variant.is_some(), variants > 1, "{}", form.service);
    }
}

#[test]
fn keys_of_inputs_are_those_of_fields() {
    for input in FORMS.iter().flat_map(|form| form.inputs) {
        assert_eq!(zweidraehte_dissect::FieldKey::find(input.key.as_str()), Some(input.key));
    }
}

/// Values can be typed in as they are shown.
#[quickcheck]
fn a_value_is_read_as_it_is_shown(Filled(draft): Filled) {
    for (input, value) in draft.inputs() {
        assert_eq!(input.kind.read(&input.kind.show(value)).as_ref(), Ok(value), "{}", input.key);
    }
}

// ================================================================================
// What was seen
// ================================================================================

/// The services as they are in the snapshots, in all encodings.
#[test]
fn a_telegram_that_was_seen_becomes_a_draft() {
    let mut without_draft = Vec::new();

    for tpdu in common::SERVICES.iter().flat_map(|(_, tpdus)| *tpdus) {
        let octets = hex(tpdu);
        let is_group = common::is_group(&octets);

        for (encoding, dissection) in [
            ("cEMI", dissect_cemi(&common::cemi(&octets, is_group), Medium::Tp1)),
            ("TP1", dissect_tp1(&common::tp1(&octets, is_group))),
            ("RF", dissect_cemi(&common::busmon(&common::rf(&octets, is_group)), Medium::Rf)),
        ] {
            match Draft::of(&dissection) {
                Some(draft) => {
                    let message = draft.message().expect("the telegram was complete");
                    assert_eq!(message[9..], octets, "{dissection}");
                }
                None => without_draft.push(format!("{encoding}: {} {tpdu}", dissection.summary.service)),
            }
        }
    }

    insta::assert_snapshot!(without_draft.join("\n"));
}

#[test]
fn a_draft_keeps_addresses_and_flags() {
    // From 1.1.5 to 1/2/3, with the priority "alarm" and a hop count of 4.
    let dissection = dissect_cemi(&hex("29 00 B8 C0 1105 0A03 01 00 81"), Medium::Tp1);
    let draft = Draft::of(&dissection).expect("a group telegram has a form");

    assert_eq!(draft.envelope.source, IndividualAddress::new(1, 1, 5));
    assert_eq!(draft.envelope.recipient, Recipient::Group(GroupAddress::from_three_level(1, 2, 3)));
    assert_eq!((draft.envelope.priority, draft.envelope.hop_count), (Priority::Alarm, 4));
    assert_eq!(draft.message(), Ok(hex("11 00 B8 C0 1105 0A03 01 00 81")));
}

#[test]
fn what_a_form_cannot_have_has_no_draft() {
    for frame in [
        // Octets behind the service, and behind a control telegram.
        "29 00 BC E0 1105 0A03 02 00 81 00",
        "29 00 B0 60 1105 0A03 01 80 00",
        // Fewer octets of memory than announced.
        "29 00 B0 60 1105 0A03 04 42 83 4000 01",
        // Cut off.
        "29 00 BC E0 1105 0A03 03 00 80 0C",
        // Not a telegram at all.
        "2B 03 03 01 06 CC",
    ] {
        let dissection = dissect_cemi(&hex(frame), Medium::Tp1);
        assert_eq!(Draft::of(&dissection), None, "{dissection}");
    }
}

// ================================================================================
// Mistakes of the user
// ================================================================================

fn draft_of(service: &str, variant: Option<&str>) -> Draft {
    let form = FORMS.iter().find(|form| form.service == service && form.variant == variant);

    Draft::new(form.expect("the service has a form"))
}

#[test]
fn values_that_do_not_fit_are_named() {
    let mut draft = draft_of("A_UserMemory_Write", None);
    draft.set("memory.address", InputValue::Number(0x4000));
    let missing = InputProblem::WrongLength { lengths: Lengths::Between(1, 15) };
    assert_eq!(draft.message(), Err(ComposeError::Input { index: 2, problem: missing }));

    draft.set("memory.address_extension", InputValue::Number(0x10));
    let too_high = InputProblem::TooHigh { max: 0x0F };
    assert_eq!(draft.message(), Err(ComposeError::Input { index: 0, problem: too_high }));

    let mut draft = draft_of("A_MemoryBit_Write", None);
    draft.set("memory.and", InputValue::Octets(vec![0xFF, 0xFF]));
    draft.set("memory.xor", InputValue::Octets(vec![0x01]));
    let other_length = InputProblem::WrongLength { lengths: Lengths::Between(2, 2) };
    assert_eq!(draft.message(), Err(ComposeError::Input { index: 2, problem: other_length }));

    let mut draft = draft_of("A_SystemNetworkParameter_Read", None);
    assert!(!draft.set("memory.data", InputValue::Octets(Vec::new())), "it has no memory");
    draft.set("parameter.test_info", InputValue::Octets(vec![0; 250]));
    assert_eq!(draft.message(), Err(ComposeError::TooLong));
}

#[test]
fn keys_are_not_in_the_debug_output() {
    let mut draft = draft_of("A_Key_Write", None);
    draft.set("access.key", InputValue::Number(0x1122_3344));

    let shown = format!("{draft:?}");
    assert!(shown.contains('•') && !shown.contains("11223344"), "{shown}");
}
