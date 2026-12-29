//! Builds fields one after the other.

use std::borrow::Cow;
use std::fmt::Display;
use std::mem;

use zweidraehte_proto::address::IndividualAddress;

use crate::decrypter::Opening;
use crate::dissect::Dissect;
use crate::field::{
    BitRange, Destination, Dissection, Field, FieldKey, FieldValue, Source, SourceKind, Summary, Value,
};
use crate::finding::{Finding, FindingKind};
use crate::values::{DecodedValue, Undecoded, Values};

/// A stretch of a source that is being turned into fields.
///
/// Every field starts where the one before ended. That the fields cover the
/// source without a gap and without an overlap therefore follows from how they
/// are built, and needs no care where a service is described. The caller says
/// how wide a field is and passes the value, which a parser of `proto`
/// determined; the tests compare that value with the bits at the position.
pub(crate) struct Scope<'a> {
    octets: &'a [u8],
    source: usize,
    values: &'a dyn Values,
    /// Bits.
    at: usize,
    end: usize,
    fields: Vec<Field>,
    findings: Vec<Finding>,
    /// What is known so far for the one line of a list.
    pub summary: Summary,
    /// What was found out about the telegram before. Whoever has a use for it
    /// takes it, as it is about the outermost envelope only.
    pub opening: Option<&'a Opening>,
    beside: Beside,
}

/// What a frame has beside the fields that are read from it.
#[derive(Default)]
struct Beside {
    /// The telegram of the outermost envelope of Data Secure, in the internal
    /// format.
    secured: Option<Vec<u8>>,
    /// Octets that are not in the frame as they are, each with its fields. The
    /// first one is source 1 of the dissection.
    sources: Vec<(Source, Vec<Field>)>,
}

impl<'a> Scope<'a> {
    /// Takes a whole frame apart. If its telegram is one of Data Secure, that
    /// is returned as well, in the internal format.
    pub fn dissect_frame(
        frame: &'a [u8],
        values: &'a dyn Values,
        opening: Option<&'a Opening>,
        content: &impl Dissect,
    ) -> (Dissection, Option<Vec<u8>>) {
        let mut scope = Self {
            octets: frame,
            source: 0,
            values,
            at: 0,
            end: frame.len() * 8,
            fields: Vec::new(),
            findings: Vec::new(),
            summary: Summary::default(),
            opening,
            beside: Beside::default(),
        };
        scope.add(content);

        let mut dissection = Dissection {
            summary: scope.summary,
            sources: vec![Source { kind: SourceKind::Frame, octets: frame.to_vec() }],
            layers: scope.fields,
            findings: scope.findings,
        };
        for (source, layers) in scope.beside.sources {
            dissection.sources.push(source);
            dissection.layers.extend(layers);
        }

        (dissection, scope.beside.secured)
    }

    /// Adds all fields of a part.
    pub fn add(&mut self, part: &impl Dissect) {
        part.dissect(self);
    }

    /// Adds what a parser returned, or everything up to the end as octets if
    /// the frame was too short for it.
    pub fn add_parsed(&mut self, part: Option<impl Dissect>) {
        match part {
            Some(part) => self.add(&part),
            None => self.undissected(FindingKind::CutOff),
        }
    }

    /// The octets that no field covers yet. Only meaningful between two
    /// octets.
    pub fn remaining(&self) -> &'a [u8] {
        &self.octets[self.at.div_ceil(8)..self.end / 8]
    }

    // ------------------------------------------------------------------------
    // Fields with a value
    // ------------------------------------------------------------------------

    pub fn number(&mut self, key: &'static str, label: &'static str, bits: usize, value: impl Into<u64>) {
        self.push(key, label, bits, FieldValue::Number(value.into()));
    }

    pub fn hex(&mut self, key: &'static str, label: &'static str, bits: usize, value: impl Into<u64>) {
        self.push(key, label, bits, FieldValue::Hex(value.into()));
    }

    /// A number with a name: that of a protocol enum of `proto`, or a text.
    pub fn named(
        &mut self,
        key: &'static str,
        label: &'static str,
        bits: usize,
        code: impl Into<u64>,
        name: impl Display,
    ) {
        self.push(key, label, bits, FieldValue::Named { code: code.into(), name: Cow::Owned(name.to_string()) });
    }

    /// Like [`named`](Self::named), for a number that is written in
    /// hexadecimal.
    pub fn named_hex(
        &mut self,
        key: &'static str,
        label: &'static str,
        bits: usize,
        code: impl Into<u64>,
        name: impl Display,
    ) {
        self.push(key, label, bits, FieldValue::NamedHex { code: code.into(), name: Cow::Owned(name.to_string()) });
    }

    /// One bit, with a text for each of its values.
    pub fn flag(&mut self, key: &'static str, label: &'static str, is_set: bool, names: [&'static str; 2]) {
        let name = Cow::Borrowed(names[usize::from(is_set)]);

        self.push(key, label, 1, FieldValue::Named { code: u64::from(is_set), name });
    }

    pub fn individual(&mut self, key: &'static str, label: &'static str, address: IndividualAddress) {
        self.push(key, label, 16, FieldValue::Individual(address));
    }

    pub fn value(&mut self, key: &'static str, label: &'static str, bits: usize, value: FieldValue) {
        self.push(key, label, bits, value);
    }

    /// Octets without a meaning that is known here. Nothing is added for none.
    pub fn octets(&mut self, key: &'static str, label: &'static str, count: usize) {
        let count = count.min(self.remaining().len());

        if count > 0 {
            let octets = self.remaining()[..count].to_vec();
            self.push(key, label, count * 8, FieldValue::Octets(octets));
        }
    }

    /// Bits that have to be 0.
    pub fn reserved(&mut self, bits: usize) {
        let value = self.peek(bits);

        if value != 0 {
            self.finding_ahead(FindingKind::ReservedBitsSet, bits);
        }
        self.push("reserved", "Reserved", bits, FieldValue::Hex(value));
    }

    /// Bits that have no meaning in this kind of message, whatever they are.
    pub fn unused(&mut self, bits: usize) {
        let value = self.peek(bits);
        self.push("unused", "Not used", bits, FieldValue::Hex(value));
    }

    /// Octets that fill up a record and have to be 0.
    pub fn padding(&mut self) {
        let bits = self.end - self.at;

        if self.remaining().iter().any(|&octet| octet != 0) {
            self.finding_ahead(FindingKind::ReservedBitsSet, bits);
        }
        self.octets("reserved", "Reserved", bits / 8);
    }

    /// The value of a group service, which is `bits` long.
    ///
    /// It is a field of its parts if somebody knows the type of the group
    /// address, and octets otherwise.
    pub fn group_value(&mut self, bits: usize, value: Value) {
        const KEY: &str = "group.value";
        const LABEL: &str = "Value";

        let decoded = match self.summary.destination {
            Some(Destination::Group(group)) => self.values.decode(group, &value),
            _ => Err(Undecoded::UnknownType),
        };
        // The parts have to be where they are said to be, whoever says it.
        let decoded = decoded.and_then(|decoded| {
            let width: usize = decoded.parts.iter().map(|part| part.width).sum();
            let fits = match value {
                Value::Short(_) => width <= bits,
                Value::Octets(_) => width == bits,
            };

            if fits { Ok((decoded, bits - width)) } else { Err(Undecoded::WrongLength) }
        });

        match decoded {
            Ok((decoded, unused)) => self.decoded_value(KEY, LABEL, bits, unused, decoded),
            Err(reason) => {
                match &value {
                    Value::Short(value) => self.hex(KEY, LABEL, bits, *value),
                    Value::Octets(octets) => self.octets(KEY, LABEL, octets.len()),
                }
                if reason == Undecoded::WrongLength {
                    self.finding_here(FindingKind::OtherDataType);
                }
            }
        }
        self.summary.value = Some(value);
    }

    fn decoded_value(
        &mut self,
        key: &'static str,
        label: &'static str,
        bits: usize,
        unused: usize,
        decoded: DecodedValue,
    ) {
        let DecodedValue { data_type, text, parts } = decoded;
        self.summary.value_text = Some(text.clone());
        let value = FieldValue::Text(text.into());

        // A single part is the value itself.
        if parts.len() <= 1 {
            self.push(key, label, bits, value);
        } else {
            self.sized_group(bits, key, label, value, |scope| {
                // A type may have fewer bits than the service has room for.
                if unused > 0 {
                    scope.reserved(unused);
                }
                for part in parts {
                    let label = match part {
                        _ if part.is_reserved => Cow::Borrowed("Reserved"),
                        _ if part.name.is_empty() => Cow::Borrowed(label),
                        _ => Cow::Owned(part.name),
                    };
                    scope.push("group.value.part", label, part.width, FieldValue::Text(part.text.into()));
                }
            });
        }
        self.push("group.data_type", "Data type", 0, FieldValue::Text(data_type.into()));
    }

    /// Hides the value of the last field.
    pub fn mark_secret(&mut self) {
        if let Some(field) = self.fields.last_mut() {
            field.is_secret = true;
        }
    }

    // ------------------------------------------------------------------------
    // Groups
    // ------------------------------------------------------------------------

    /// A group of the fields that `build` adds.
    pub fn group(
        &mut self,
        key: &'static str,
        label: &'static str,
        value: FieldValue,
        build: impl FnOnce(&mut Scope<'a>),
    ) {
        self.group_until(self.end, key, label, value, build);
    }

    /// A group of exactly the next `count` octets. What `build` leaves over is
    /// added to it as surplus.
    pub fn group_of(
        &mut self,
        count: usize,
        key: &'static str,
        label: &'static str,
        value: FieldValue,
        build: impl FnOnce(&mut Scope<'a>),
    ) {
        self.group_until(self.at + count * 8, key, label, value, |scope| {
            build(scope);
            scope.surplus();
        });
    }

    /// Like [`group_of`](Self::group_of), for a group that does not start or end
    /// between two octets.
    pub fn sized_group(
        &mut self,
        bits: usize,
        key: &'static str,
        label: &'static str,
        value: FieldValue,
        build: impl FnOnce(&mut Scope<'a>),
    ) {
        self.group_until(self.at + bits, key, label, value, build);
    }

    fn group_until(
        &mut self,
        end: usize,
        key: &'static str,
        label: &'static str,
        value: FieldValue,
        build: impl FnOnce(&mut Scope<'a>),
    ) {
        let start = self.at;
        let mut inner = Scope {
            octets: self.octets,
            source: self.source,
            values: self.values,
            at: start,
            end: end.min(self.end),
            fields: Vec::new(),
            findings: Vec::new(),
            summary: mem::take(&mut self.summary),
            opening: self.opening,
            beside: mem::take(&mut self.beside),
        };
        build(&mut inner);

        self.at = inner.at;
        self.summary = inner.summary;
        self.beside = inner.beside;
        self.findings.append(&mut inner.findings);

        let len = self.at - start;
        self.fields.push(Field {
            key: FieldKey::new(key),
            label: Cow::Borrowed(label),
            value,
            at: (len > 0).then(|| BitRange::new(self.source, start, len)),
            is_secret: false,
            children: inner.fields,
        });
    }

    // ------------------------------------------------------------------------
    // What is not in the frame as it is
    // ------------------------------------------------------------------------

    /// Remembers the telegram of an envelope, unless this one is within
    /// another.
    pub fn secured(&mut self, message: &[u8]) {
        self.beside.secured.get_or_insert_with(|| message.to_vec());
    }

    /// Adds what was in an envelope.
    pub fn decrypted(&mut self, octets: &[u8], build: impl FnOnce(&mut Scope<'_>)) {
        self.beside(SourceKind::Decrypted, octets, build);
    }

    /// Adds what several blocks of the frame carry together. Returns whether
    /// there is a secret in it, which has to be hidden in the blocks as well.
    pub fn reassembled(&mut self, octets: &[u8], build: impl FnOnce(&mut Scope<'_>)) -> bool {
        self.beside(SourceKind::Reassembled, octets, build)
    }

    /// Adds octets that are not in the frame as they are. Their fields come
    /// after those of the frame.
    fn beside(&mut self, kind: SourceKind, octets: &[u8], build: impl FnOnce(&mut Scope<'_>)) -> bool {
        // The place is taken first: what is built can add another source.
        let index = self.beside.sources.len();
        self.beside.sources.push((Source { kind, octets: octets.to_vec() }, Vec::new()));

        let mut inner = Scope {
            octets,
            source: index + 1,
            values: self.values,
            at: 0,
            end: octets.len() * 8,
            fields: Vec::new(),
            findings: Vec::new(),
            summary: mem::take(&mut self.summary),
            opening: self.opening,
            beside: mem::take(&mut self.beside),
        };
        build(&mut inner);

        self.summary = inner.summary;
        self.beside = inner.beside;
        self.findings.append(&mut inner.findings);

        let has_secret = inner.fields.iter().flat_map(Field::descendants).any(|field| field.is_secret);
        self.beside.sources[index].1 = inner.fields;

        has_secret
    }

    // ------------------------------------------------------------------------
    // What does not fit
    // ------------------------------------------------------------------------

    pub fn finding(&mut self, kind: FindingKind) {
        self.findings.push(Finding { kind, at: None });
    }

    /// A finding about the field that was added last.
    pub fn finding_here(&mut self, kind: FindingKind) {
        let at = self.fields.last().and_then(|field| field.at);
        self.findings.push(Finding { kind, at });
    }

    /// A finding about the bits that come next.
    fn finding_ahead(&mut self, kind: FindingKind, bits: usize) {
        let len = bits.min(self.end - self.at);
        self.findings.push(Finding { kind, at: (len > 0).then(|| BitRange::new(self.source, self.at, len)) });
    }

    /// Everything up to the end, with a finding that says why it is not taken
    /// apart further.
    pub fn undissected(&mut self, kind: FindingKind) {
        let bits = self.end - self.at;
        self.finding_ahead(kind, bits);

        self.rest("undissected", "Octets");
    }

    /// Everything up to the end, which should not be there.
    pub fn surplus(&mut self) {
        let bits = self.end - self.at;

        if bits > 0 {
            self.finding_ahead(FindingKind::SurplusOctets, bits);
            self.rest("surplus", "Surplus octets");
        }
    }

    fn rest(&mut self, key: &'static str, label: &'static str) {
        // A part of an octet can be left when the frame ends within a service.
        let unaligned = (8 - self.at % 8) % 8;
        let unaligned = unaligned.min(self.end - self.at);

        if unaligned > 0 {
            let value = self.peek(unaligned);
            self.push(key, label, unaligned, FieldValue::Hex(value));
        }
        self.octets(key, label, self.remaining().len());
    }

    // ------------------------------------------------------------------------

    fn push(&mut self, key: &'static str, label: impl Into<Cow<'static, str>>, bits: usize, value: FieldValue) {
        debug_assert!(self.at + bits <= self.end, "{key} is outside of its frame");

        // Callers check the length first. Should one forget to, the field gets
        // shorter instead of pointing outside of the frame.
        let len = bits.min(self.end - self.at);
        let at = (len > 0).then(|| BitRange::new(self.source, self.at, len));
        self.at += len;

        self.fields.push(Field {
            key: FieldKey::new(key),
            label: label.into(),
            value,
            at,
            is_secret: false,
            children: Vec::new(),
        });
    }

    fn peek(&self, bits: usize) -> u64 {
        read_bits(self.octets, self.at, bits.min(self.end - self.at))
    }
}

/// Up to 64 bits from `start` on, counted from the highest bit of the first
/// octet.
fn read_bits(octets: &[u8], start: usize, len: usize) -> u64 {
    (start..start + len).fold(0, |value, bit| value << 1 | u64::from(octets[bit / 8] >> (7 - bit % 8) & 1))
}
