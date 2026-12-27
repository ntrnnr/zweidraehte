//! What the value of a group service means, which its telegram does not say.

use zweidraehte_proto::address::GroupAddress;

use crate::field::Value;

/// Knows the datapoint types of group addresses, such as from a project.
///
/// `()` knows none.
pub trait Values {
    /// Read `value`, which was sent to `group`.
    ///
    /// # Errors
    ///
    /// [`Undecoded`] says why it cannot be read. The value is shown as octets
    /// then.
    fn decode(&self, group: GroupAddress, value: &Value) -> Result<DecodedValue, Undecoded>;
}

impl Values for () {
    fn decode(&self, _group: GroupAddress, _value: &Value) -> Result<DecodedValue, Undecoded> {
        Err(Undecoded::UnknownType)
    }
}

/// A value that was read by its datapoint type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedValue {
    /// The type, such as `9.001`.
    pub data_type: String,
    /// The whole value in one line, such as `21.5 °C`.
    pub text: String,
    /// What it consists of, from its highest bit on.
    pub parts: Vec<ValuePart>,
}

/// A part of a [`DecodedValue`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValuePart {
    /// What it is called; empty if it has no name.
    pub name: String,
    pub text: String,
    /// The number of bits.
    pub width: usize,
    /// It has no meaning.
    pub is_reserved: bool,
}

/// Why a value was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Undecoded {
    /// Nobody knows the datapoint type of the group address, or how to read
    /// values of it.
    UnknownType,
    /// The value is shorter or longer than its type. It is worth a finding: a
    /// device uses the group address for something else.
    WrongLength,
}
