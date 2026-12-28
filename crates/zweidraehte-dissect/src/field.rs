//! What a dissection consists of.

use std::borrow::Cow;

use zweidraehte_proto::address::{GroupAddress, IndividualAddress};
use zweidraehte_proto::messages::knx::Priority;

use crate::finding::Finding;

/// A frame that was taken apart.
///
/// Its `Display` prints the fields as an indented tree, followed by the
/// findings.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Dissection {
    pub summary: Summary,
    /// What the positions of the fields refer to. The first one is the frame
    /// itself.
    pub sources: Vec<Source>,
    /// The outermost fields, in the order of the frame.
    pub layers: Vec<Field>,
    pub findings: Vec<Finding>,
}

/// Octets that fields were read from.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Source {
    pub kind: SourceKind,
    pub octets: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SourceKind {
    /// The frame as it was received.
    Frame,
    /// What a telegram of Data Secure had encrypted.
    Decrypted,
}

/// What a list of telegrams shows in one line.
#[derive(Debug, Clone, PartialEq, Default)]
#[non_exhaustive]
pub struct Summary {
    /// The innermost service that was understood, such as
    /// `A_GroupValue_Write`, `T_Connect` or `ACK`.
    pub service: Cow<'static, str>,
    pub source: Option<IndividualAddress>,
    pub destination: Option<Destination>,
    pub priority: Option<Priority>,
    /// The telegram is one of Data Secure, whether it could be opened or not.
    pub is_secured: bool,
    /// The value of a group service.
    pub value: Option<Value>,
    /// What it means, if the datapoint type of the group address is known.
    pub value_text: Option<String>,
}

/// Whom a telegram is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Destination {
    Individual(IndividualAddress),
    Group(GroupAddress),
    Broadcast,
    SystemBroadcast,
    /// The group of a poll, which is no group address.
    PollGroup(u16),
    /// A zone, in the format that the extended frame format says.
    Zone(u16),
}

/// The value of a group service, whose meaning takes a datapoint type.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Value {
    /// Up to 6 bits that share an octet with the service.
    Short(u8),
    Octets(Vec<u8>),
}

/// One field of a frame, or a group of them.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Field {
    pub key: FieldKey,
    /// The term of the standard, which is not translated, or what a datapoint
    /// type calls a part of a value.
    pub label: Cow<'static, str>,
    pub value: FieldValue,
    /// `None` for something that is derived and has no bits of its own.
    pub at: Option<BitRange>,
    /// The value is a key or a password. A front end hides it, and the octets
    /// it was read from, until asked for them.
    pub is_secret: bool,
    /// If any child has a position, the children together have that of their
    /// parent.
    pub children: Vec<Field>,
}

impl Field {
    /// The field itself, followed by everything below it.
    pub fn descendants(&self) -> impl Iterator<Item = &Field> {
        let mut pending = vec![self];

        std::iter::from_fn(move || {
            let field = pending.pop()?;
            pending.extend(field.children.iter().rev());

            Some(field)
        })
    }
}

/// Identifies a kind of field, such as `ldata.source`, the same in every frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FieldKey(&'static str);

impl FieldKey {
    pub(crate) const fn new(key: &'static str) -> Self {
        Self(key)
    }

    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

impl std::fmt::Display for FieldKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

/// Value of a field.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum FieldValue {
    /// Only the children say something.
    None,
    Number(u64),
    /// A number that is usually written in hexadecimal, such as an address in
    /// memory.
    Hex(u64),
    /// A number the standard has a name for.
    Named {
        code: u64,
        name: Cow<'static, str>,
    },
    /// The same for a number that the standard writes in hexadecimal, such as
    /// a message code or a return code.
    NamedHex {
        code: u64,
        name: Cow<'static, str>,
    },
    Individual(IndividualAddress),
    Group(GroupAddress),
    Octets(Vec<u8>),
    /// A summary of the children.
    Text(Cow<'static, str>),
}

/// Bits of a [`Source`], counted from the highest bit of its first octet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct BitRange {
    /// Index in [`Dissection::sources`].
    pub source: usize,
    pub start: usize,
    pub len: usize,
}

impl BitRange {
    pub(crate) const fn new(source: usize, start: usize, len: usize) -> Self {
        Self { source, start, len }
    }

    /// The first bit after the range.
    pub const fn end(self) -> usize {
        self.start + self.len
    }

    /// The octets that have at least one bit of the range.
    pub const fn octets(self) -> std::ops::Range<usize> {
        self.start / 8..self.end().div_ceil(8)
    }

    /// Whether the range starts and ends between two octets.
    pub const fn is_whole_octets(self) -> bool {
        self.start.is_multiple_of(8) && self.len.is_multiple_of(8)
    }
}
