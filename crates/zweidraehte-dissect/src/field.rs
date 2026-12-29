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
    /// What several blocks of an RF frame carry together. The check octets of
    /// each block are between its pieces in the frame.
    Reassembled,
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
    /// The frame was on the bus before, and was not acknowledged as it should.
    pub is_repeated: bool,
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

/// What a [`FieldKey`] can be, in the order of the alphabet.
const FIELD_KEYS: &[&str] = &[
    "access.key",
    "access.level",
    "ack",
    "adc.channel",
    "adc.count",
    "adc.sum",
    "address.backbone_key",
    "address.domain",
    "address.domain_first",
    "address.domain_last",
    "address.domain_low",
    "address.domain_octets",
    "address.multicast",
    "address.new",
    "address.range",
    "address.security_version",
    "address.selection",
    "address.serial",
    "address.start",
    "apdu",
    "apdu.apci",
    "cemi",
    "cemi.code",
    "cemi.info",
    "cemi.info_length",
    "descriptor.data",
    "descriptor.mask",
    "descriptor.type",
    "function.data",
    "group.data_type",
    "group.value",
    "group.value.part",
    "info",
    "info.bibat_block",
    "info.bibat_control",
    "info.bit_error",
    "info.data",
    "info.delay",
    "info.extended_timestamp",
    "info.frame_error",
    "info.length",
    "info.lost",
    "info.manufacturer",
    "info.overflow",
    "info.parity_error",
    "info.pl_domain",
    "info.rf_battery",
    "info.rf_call_channel",
    "info.rf_fast_ack",
    "info.rf_frame_number",
    "info.rf_reception",
    "info.rf_retransmitter_strength",
    "info.rf_route_last",
    "info.rf_serial",
    "info.rf_strength",
    "info.rf_transmission",
    "info.rf_unidirectional",
    "info.sequence",
    "info.subfunction",
    "info.timestamp",
    "info.type",
    "ldata",
    "ldata.ack",
    "ldata.address_type",
    "ldata.confirm",
    "ldata.destination",
    "ldata.fixed",
    "ldata.format",
    "ldata.frame_type",
    "ldata.hop_count",
    "ldata.length",
    "ldata.priority",
    "ldata.repeat",
    "ldata.source",
    "ldata.system_broadcast",
    "link.action",
    "link.group_address",
    "link.group_object",
    "link.sending",
    "link.sending_index",
    "link.start_index",
    "load",
    "load.application",
    "load.callback",
    "load.crc",
    "load.event",
    "load.fill",
    "load.init",
    "load.length",
    "load.machine",
    "load.manufacturer",
    "load.memory_attributes",
    "load.memory_type",
    "load.mode",
    "load.object_count",
    "load.object_table",
    "load.objects",
    "load.pei_handler",
    "load.pei_type",
    "load.read_level",
    "load.save",
    "load.segment",
    "load.segment_0",
    "load.segment_1",
    "load.segment_id",
    "load.size",
    "load.start",
    "load.state",
    "load.version",
    "load.write_level",
    "manufacturer.data",
    "manufacturer.id",
    "memory.address",
    "memory.address_extension",
    "memory.and",
    "memory.count",
    "memory.crc",
    "memory.data",
    "memory.xor",
    "parameter.operand",
    "parameter.test_info",
    "parameter.value",
    "pl110.domain",
    "poll",
    "poll.answers",
    "poll.control",
    "poll.control_1",
    "poll.control_2",
    "poll.data",
    "poll.group",
    "poll.slots",
    "poll.source",
    "property.count",
    "property.data",
    "property.description_type",
    "property.dpt_main",
    "property.dpt_sub",
    "property.elements",
    "property.error",
    "property.id",
    "property.index",
    "property.max_elements",
    "property.object_index",
    "property.object_instance",
    "property.object_type",
    "property.read_level",
    "property.start",
    "property.type",
    "property.write_level",
    "property.writeable",
    "reserved",
    "restart.channel",
    "restart.erase_code",
    "restart.error",
    "restart.process_time",
    "restart.response",
    "restart.type",
    "return_code",
    "rf.battery",
    "rf.block",
    "rf.c_field",
    "rf.check",
    "rf.control",
    "rf.data",
    "rf.escape",
    "rf.extension_type",
    "rf.first_block",
    "rf.frame_number",
    "rf.frame_type",
    "rf.length",
    "rf.repetition",
    "rf.route_last",
    "rf.sender",
    "rf.strength",
    "rf.unidirectional",
    "run",
    "run.event",
    "run.state",
    "secure.algorithm",
    "secure.apdu",
    "secure.challenge",
    "secure.control",
    "secure.decrypted",
    "secure.key",
    "secure.mac",
    "secure.payload",
    "secure.plain_challenge",
    "secure.random",
    "secure.sequence",
    "secure.sequence_expected",
    "secure.sequence_local",
    "secure.sequence_remote",
    "secure.serial",
    "secure.service",
    "secure.system_broadcast",
    "secure.tool_access",
    "surplus",
    "tdata",
    "tp1.check",
    "tpci",
    "tpci.control",
    "tpci.kind",
    "tpci.numbered",
    "tpci.sequence",
    "tpci.surplus",
    "tpci.type",
    "undissected",
    "unused",
];

impl FieldKey {
    pub(crate) fn new(key: &'static str) -> Self {
        debug_assert!(FIELD_KEYS.binary_search(&key).is_ok(), "{key} is not in the list of keys");

        Self(key)
    }

    /// The same for a constant, which cannot be checked. A test has to.
    pub(crate) const fn unchecked(key: &'static str) -> Self {
        Self(key)
    }

    /// Every key there is, in the order of the alphabet.
    pub fn all() -> impl Iterator<Item = Self> {
        FIELD_KEYS.iter().map(|key| Self(key))
    }

    /// The key that is written as `key`, if there is one.
    pub fn find(key: &str) -> Option<Self> {
        let key = key.to_ascii_lowercase();

        FIELD_KEYS.binary_search(&key.as_str()).ok().map(|index| Self(FIELD_KEYS[index]))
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
