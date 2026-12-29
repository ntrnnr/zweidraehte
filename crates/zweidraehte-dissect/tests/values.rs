//! Values of group services whose datapoint type somebody knows.

mod common;

use zweidraehte_dissect::compose::Draft;
use zweidraehte_dissect::{
    DecodedValue, Dissection, Dissector, Field, FindingKind, Medium, Undecoded, Value, ValuePart, Values,
};
use zweidraehte_proto::address::GroupAddress;

/// Says the same of every value, whatever it is.
struct Always(Result<DecodedValue, Undecoded>);

impl Values for Always {
    fn decode(&self, group: GroupAddress, _value: &Value) -> Result<DecodedValue, Undecoded> {
        assert_eq!(group.to_string(), "1/2/3");

        self.0.clone()
    }
}

fn part(name: &str, text: &str, width: usize) -> ValuePart {
    ValuePart { name: name.into(), text: text.into(), width, is_reserved: false }
}

fn decoded(text: &str, parts: Vec<ValuePart>) -> Always {
    Always(Ok(DecodedValue { data_type: "3.007".into(), text: text.into(), parts }))
}

fn dissect(tpdu: &str, values: &dyn Values) -> Dissection {
    let frame = common::cemi(&common::hex(tpdu), true);
    let dissection = Dissector::default().with_values(values).dissect_cemi(&frame, Medium::Tp1);

    // The innermost fields still cover every bit once.
    let mut next = 0;
    let fields = dissection.layers.iter().flat_map(Field::descendants);
    for at in fields.filter(|field| field.children.is_empty()).filter_map(|field| field.at) {
        assert_eq!(at.start, next, "{dissection}");
        next = at.end();
    }
    assert_eq!(next, frame.len() * 8, "{dissection}");

    dissection
}

/// The last lines of the tree, without the positions.
fn last_lines(dissection: &Dissection, count: usize) -> Vec<String> {
    let shown = dissection.to_string();
    let lines: Vec<&str> = shown.lines().collect();

    lines[lines.len() - count..].iter().map(|line| line.trim().to_owned()).collect()
}

#[test]
fn a_value_of_one_part_is_one_field() {
    let dissection = dissect("00 80 0C 33", &decoded("21.5 °C", vec![part("", "21.5 °C", 16)]));

    assert_eq!(dissection.summary.value_text.as_deref(), Some("21.5 °C"));
    assert_eq!(dissection.summary.value, Some(Value::Octets(vec![0x0C, 0x33])));
    assert_eq!(last_lines(&dissection, 2), ["Value: 21.5 °C [11-12]", "Data type: 3.007"]);
    assert!(dissection.findings.is_empty());
}

#[test]
fn the_parts_of_a_short_value_are_at_its_lowest_bits() {
    let parts = vec![part("", "Increase", 1), part("StepCode", "3", 3)];
    let dissection = dissect("00 8B", &decoded("Increase, StepCode 3", parts));

    assert_eq!(last_lines(&dissection, 5), [
        "Value: Increase, StepCode 3 [10]",
        "..00 .... Reserved: 0x0 [10]",
        ".... 1... Value: Increase [10]",
        ".... .011 StepCode: 3 [10]",
        "Data type: 3.007",
    ]);
}

#[test]
fn a_value_that_does_not_fit_its_type_stays_octets() {
    // The same if whoever knows the type is wrong about the length.
    for values in [Always(Err(Undecoded::WrongLength)), decoded("21.5 °C", vec![part("", "21.5 °C", 8)])] {
        let dissection = dissect("00 80 0C 33", &values);

        assert_eq!(dissection.summary.value_text, None);
        let kinds: Vec<_> = dissection.findings.iter().map(|finding| &finding.kind).collect();
        assert_eq!(kinds, [&FindingKind::OtherDataType]);
        assert!(dissection.to_string().contains("Value: 0C 33"), "{dissection}");
    }

    let dissection = dissect("00 80 0C 33", &Always(Err(Undecoded::UnknownType)));
    assert!(dissection.findings.is_empty());
}

/// A draft has the octets, also where the tree shows what they mean.
#[test]
fn a_decoded_value_is_in_the_draft() {
    let short = decoded("Increase, StepCode 3", vec![part("", "Increase", 1), part("StepCode", "3", 3)]);
    let long = decoded("21.5 °C", vec![part("", "21.5 °C", 16)]);

    for (tpdu, values) in [("00 8B", short), ("00 80 0C 33", long)] {
        let draft = Draft::of(&dissect(tpdu, &values)).expect("a group telegram has a form");
        let message = draft.message().expect("the telegram was complete");
        assert_eq!(message[9..], common::hex(tpdu));
    }
}
