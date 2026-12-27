//! Builds fields one after the other.

use std::borrow::Cow;
use std::fmt::Display;
use std::mem;

use zweidraehte_proto::address::IndividualAddress;

use crate::dissect::Dissect;
use crate::field::{BitRange, Dissection, Field, FieldKey, FieldValue, Source, SourceKind, Summary};
use crate::finding::{Finding, FindingKind};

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
    /// Bits.
    at: usize,
    end: usize,
    fields: Vec<Field>,
    findings: Vec<Finding>,
    /// What is known so far for the one line of a list.
    pub summary: Summary,
}

impl<'a> Scope<'a> {
    /// Takes a whole frame apart.
    pub fn dissect_frame(frame: &'a [u8], content: &impl Dissect) -> Dissection {
        let mut scope = Self {
            octets: frame,
            source: 0,
            at: 0,
            end: frame.len() * 8,
            fields: Vec::new(),
            findings: Vec::new(),
            summary: Summary::default(),
        };
        scope.add(content);

        Dissection {
            summary: scope.summary,
            sources: vec![Source { kind: SourceKind::Frame, octets: frame.to_vec() }],
            layers: scope.fields,
            findings: scope.findings,
        }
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
            at: start,
            end: end.min(self.end),
            fields: Vec::new(),
            findings: Vec::new(),
            summary: mem::take(&mut self.summary),
        };
        build(&mut inner);

        self.at = inner.at;
        self.summary = inner.summary;
        self.findings.append(&mut inner.findings);

        let len = self.at - start;
        self.fields.push(Field {
            key: FieldKey::new(key),
            label,
            value,
            at: (len > 0).then(|| BitRange::new(self.source, start, len)),
            is_secret: false,
            children: inner.fields,
        });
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

    fn push(&mut self, key: &'static str, label: &'static str, bits: usize, value: FieldValue) {
        debug_assert!(self.at + bits <= self.end, "{key} is outside of its frame");

        // Callers check the length first. Should one forget to, the field gets
        // shorter instead of pointing outside of the frame.
        let len = bits.min(self.end - self.at);
        let at = (len > 0).then(|| BitRange::new(self.source, self.at, len));
        self.at += len;

        self.fields.push(Field { key: FieldKey::new(key), label, value, at, is_secret: false, children: Vec::new() });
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
