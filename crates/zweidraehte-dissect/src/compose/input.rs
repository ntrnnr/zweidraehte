//! What a form asks for.

use std::fmt::Display;
use std::ops::RangeInclusive;

use zweidraehte_proto::address::{GroupAddress, IndividualAddress};

use crate::field::{BitRange, FieldKey};

/// One value that a form needs.
///
/// It has the key and the label of the field that shows the value in a
/// [`Dissection`](crate::Dissection) of the telegram.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub struct Input {
    pub key: FieldKey,
    pub label: &'static str,
    pub kind: InputKind,
    /// The value is a key. A front end hides it until asked for it.
    pub is_secret: bool,
    default: u64,
    /// The key of the input that this one has to be as long as.
    pub(super) as_long_as: Option<&'static str>,
}

impl Input {
    const fn new(key: &'static str, label: &'static str, kind: InputKind) -> Self {
        Self { key: FieldKey::unchecked(key), label, kind, is_secret: false, default: 0, as_long_as: None }
    }

    pub(super) const fn number(key: &'static str, label: &'static str, max: u64) -> Self {
        Self::new(key, label, InputKind::Number { max })
    }

    pub(super) const fn hex(key: &'static str, label: &'static str, bits: u32) -> Self {
        Self::new(key, label, InputKind::Hex { bits })
    }

    pub(super) const fn choice(
        key: &'static str,
        label: &'static str,
        choices: &'static [(u64, &'static str)],
    ) -> Self {
        Self::new(key, label, InputKind::Choice(choices))
    }

    pub(super) const fn individual(key: &'static str, label: &'static str) -> Self {
        Self::new(key, label, InputKind::Individual)
    }

    pub(super) const fn group(key: &'static str, label: &'static str) -> Self {
        Self::new(key, label, InputKind::Group)
    }

    pub(super) const fn groups(key: &'static str, label: &'static str, max: usize) -> Self {
        Self::new(key, label, InputKind::Groups { max })
    }

    pub(super) const fn octets(key: &'static str, label: &'static str, lengths: Lengths) -> Self {
        Self::new(key, label, InputKind::Octets(lengths))
    }

    pub(super) const fn starting_with(self, default: u64) -> Self {
        Self { default, ..self }
    }

    pub(super) const fn as_long_as(self, key: &'static str) -> Self {
        Self { as_long_as: Some(key), ..self }
    }

    pub(super) const fn secret(self) -> Self {
        Self { is_secret: true, ..self }
    }

    /// What a new form has here. Octets start empty, which is too short for
    /// some of them.
    pub fn default_value(&self) -> InputValue {
        match self.kind {
            InputKind::Number { .. } | InputKind::Hex { .. } | InputKind::Choice(_) => InputValue::Number(self.default),
            InputKind::Individual => InputValue::Individual(IndividualAddress([0, 0])),
            InputKind::Group => InputValue::Group(GroupAddress([0, 0])),
            InputKind::Groups { .. } => InputValue::Groups(Vec::new()),
            InputKind::Octets(_) => InputValue::Octets(Vec::new()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub enum InputKind {
    Number {
        max: u64,
    },
    /// A number that is usually written in hexadecimal.
    Hex {
        bits: u32,
    },
    /// The numbers with a name. Others up to 255 are allowed as well, unless
    /// there are only two, which are those of a flag.
    Choice(&'static [(u64, &'static str)]),
    Individual,
    Group,
    Groups {
        max: usize,
    },
    Octets(Lengths),
}

/// How many octets there can be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Lengths {
    Between(usize, usize),
    OneOf(&'static [usize]),
}

impl Lengths {
    pub(super) const fn exactly(len: usize) -> Self {
        Self::Between(len, len)
    }

    pub fn contains(self, len: usize) -> bool {
        match self {
            Self::Between(min, max) => (min..=max).contains(&len),
            Self::OneOf(lengths) => lengths.contains(&len),
        }
    }
}

/// The value of an [`Input`].
///
/// It is printed the way that [`InputKind::read`] takes it, except that a
/// number does not know whether it is one in hexadecimal: see
/// [`InputKind::show`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum InputValue {
    Number(u64),
    Individual(IndividualAddress),
    Group(GroupAddress),
    Groups(Vec<GroupAddress>),
    Octets(Vec<u8>),
}

/// Why something cannot be the value of an [`Input`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InputProblem {
    /// There is nothing.
    Missing,
    NotANumber,
    /// The number is above the highest one.
    TooHigh {
        max: u64,
    },
    /// Octets have two hexadecimal digits each.
    NotOctets,
    WrongLength {
        lengths: Lengths,
    },
    NotAnAddress,
    TooMany {
        max: usize,
    },
    /// The value belongs to an input of another kind.
    WrongKind,
}

impl InputKind {
    /// The highest number, for the kinds that have one.
    pub fn max(self) -> Option<u64> {
        match self {
            Self::Number { max } => Some(max),
            Self::Hex { bits } => Some(u64::MAX >> (64 - bits)),
            Self::Choice(choices) => Some(if choices.len() == 2 { 1 } else { 0xFF }),
            Self::Individual | Self::Group | Self::Groups { .. } | Self::Octets(_) => None,
        }
    }

    /// Whether `value` can go into the telegram.
    ///
    /// # Errors
    ///
    /// Says what is wrong with it.
    pub fn check(self, value: &InputValue) -> Result<(), InputProblem> {
        match (self, value) {
            (Self::Number { .. } | Self::Hex { .. } | Self::Choice(_), InputValue::Number(number)) => {
                match self.max() {
                    Some(max) if *number > max => Err(InputProblem::TooHigh { max }),
                    _ => Ok(()),
                }
            }
            (Self::Individual, InputValue::Individual(_)) | (Self::Group, InputValue::Group(_)) => Ok(()),
            (Self::Groups { max }, InputValue::Groups(groups)) => {
                if groups.len() > max {
                    Err(InputProblem::TooMany { max })
                } else {
                    Ok(())
                }
            }
            (Self::Octets(lengths), InputValue::Octets(octets)) => {
                if lengths.contains(octets.len()) {
                    Ok(())
                } else {
                    Err(InputProblem::WrongLength { lengths })
                }
            }
            _ => Err(InputProblem::WrongKind),
        }
    }

    /// The value that was typed in as `text`.
    ///
    /// # Errors
    ///
    /// Says why it is none, or why it cannot go into the telegram.
    pub fn read(self, text: &str) -> Result<InputValue, InputProblem> {
        let text = text.trim();
        let may_be_empty = matches!(self, Self::Groups { .. } | Self::Octets(_));
        if text.is_empty() && !may_be_empty {
            return Err(InputProblem::Missing);
        }

        let value = match self {
            Self::Number { .. } | Self::Choice(_) => InputValue::Number(match hex_digits(text) {
                Some(digits) => parse_hex(digits)?,
                None => text.parse().map_err(|_| InputProblem::NotANumber)?,
            }),
            Self::Hex { .. } => InputValue::Number(parse_hex(hex_digits(text).unwrap_or(text))?),
            Self::Individual => InputValue::Individual(text.parse().map_err(|_| InputProblem::NotAnAddress)?),
            Self::Group => InputValue::Group(text.parse().map_err(|_| InputProblem::NotAnAddress)?),
            Self::Groups { .. } => InputValue::Groups(
                text.split([',', ' '])
                    .filter(|address| !address.is_empty())
                    .map(|address| address.parse().map_err(|_| InputProblem::NotAnAddress))
                    .collect::<Result<_, _>>()?,
            ),
            Self::Octets(_) => InputValue::Octets(read_octets(text).ok_or(InputProblem::NotOctets)?),
        };
        self.check(&value)?;

        Ok(value)
    }

    /// The text for `value` that [`read`](Self::read) turns into it again.
    pub fn show(self, value: &InputValue) -> String {
        match (self, value) {
            (Self::Hex { bits }, InputValue::Number(number)) => {
                format!("0x{number:0width$X}", width = bits.div_ceil(4) as usize)
            }
            (_, InputValue::Number(number)) => number.to_string(),
            (_, InputValue::Individual(address)) => address.to_string(),
            (_, InputValue::Group(address)) => address.to_string(),
            (_, InputValue::Groups(addresses)) => join(addresses, ", "),
            (_, InputValue::Octets(octets)) => {
                join(&octets.iter().map(|octet| format!("{octet:02X}")).collect::<Vec<_>>(), " ")
            }
        }
    }

    /// The value in the bits `at` of `octets`.
    pub(super) fn value_at(self, octets: &[u8], at: BitRange) -> InputValue {
        let address = || [octets[at.octets().start], octets[at.octets().start + 1]];

        match self {
            Self::Number { .. } | Self::Hex { .. } | Self::Choice(_) => InputValue::Number(bits(octets, at)),
            Self::Individual => InputValue::Individual(IndividualAddress(address())),
            Self::Group => InputValue::Group(GroupAddress(address())),
            Self::Groups { .. } => InputValue::Groups(vec![GroupAddress(address())]),
            Self::Octets(_) => InputValue::Octets(octets[at.octets()].to_vec()),
        }
    }

    /// How wide a field for the value can be. A field of any other width is
    /// not the one that is meant.
    pub(super) fn field_bits(self) -> RangeInclusive<usize> {
        match self {
            Self::Number { .. } | Self::Hex { .. } | Self::Choice(_) => 1..=64,
            Self::Individual | Self::Group | Self::Groups { .. } => 16..=16,
            Self::Octets(_) => 8..=usize::MAX,
        }
    }
}

/// What comes behind `0x`.
fn hex_digits(text: &str) -> Option<&str> {
    text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"))
}

fn parse_hex(digits: &str) -> Result<u64, InputProblem> {
    // The parser of the standard library takes a sign as well.
    if !digits.bytes().all(|digit| digit.is_ascii_hexdigit()) {
        return Err(InputProblem::NotANumber);
    }

    u64::from_str_radix(digits, 16).map_err(|_| InputProblem::NotANumber)
}

/// Octets of two digits each, with or without something between them.
fn read_octets(text: &str) -> Option<Vec<u8>> {
    let mut octets = Vec::new();

    for piece in text.split([' ', ',', ':', '-', '\n', '\t']) {
        if !piece.len().is_multiple_of(2) || !piece.is_ascii() {
            return None;
        }
        for pair in piece.as_bytes().chunks(2) {
            let digit = |at: usize| (pair[at] as char).to_digit(16);
            octets.push((digit(0)? << 4 | digit(1)?) as u8);
        }
    }

    Some(octets)
}

fn join(items: &[impl Display], separator: &str) -> String {
    items.iter().map(ToString::to_string).collect::<Vec<_>>().join(separator)
}

fn bits(octets: &[u8], at: BitRange) -> u64 {
    (at.start..at.end()).fold(0, |value, bit| value << 1 | u64::from(octets[bit / 8] >> (7 - bit % 8) & 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_read_as_they_are_written() {
        let number = InputKind::Number { max: 4095 };
        assert_eq!(number.read(" 54 "), Ok(InputValue::Number(54)));
        assert_eq!(number.read("0x36"), Ok(InputValue::Number(54)));
        assert_eq!(number.read("4096"), Err(InputProblem::TooHigh { max: 4095 }));
        assert_eq!(number.read(""), Err(InputProblem::Missing));
        assert_eq!(number.read("-1"), Err(InputProblem::NotANumber));

        let hex = InputKind::Hex { bits: 16 };
        assert_eq!(hex.read("4000"), Ok(InputValue::Number(0x4000)));
        assert_eq!(hex.read("0x4000"), Ok(InputValue::Number(0x4000)));
        assert_eq!(hex.read("+4000"), Err(InputProblem::NotANumber));
        assert_eq!(hex.read("10000"), Err(InputProblem::TooHigh { max: 0xFFFF }));
        assert_eq!(hex.show(&InputValue::Number(0x40)), "0x0040");

        let octets = InputKind::Octets(Lengths::Between(1, 3));
        for text in ["00FA12", "00 FA 12", "00:fa:12", "00, FA, 12"] {
            assert_eq!(octets.read(text), Ok(InputValue::Octets(vec![0x00, 0xFA, 0x12])), "{text}");
        }
        for text in ["0", "00 F", "0G", "é"] {
            assert_eq!(octets.read(text), Err(InputProblem::NotOctets), "{text}");
        }
        assert!(matches!(octets.read(""), Err(InputProblem::WrongLength { .. })));

        let groups = InputKind::Groups { max: 2 };
        assert_eq!(groups.read(""), Ok(InputValue::Groups(Vec::new())));
        assert_eq!(
            groups.read("1/2/3, 4/5/6"),
            Ok(InputValue::Groups(vec![
                GroupAddress::from_three_level(1, 2, 3),
                GroupAddress::from_three_level(4, 5, 6)
            ]))
        );
        assert_eq!(groups.read("1/2/3 1/2/4 1/2/5"), Err(InputProblem::TooMany { max: 2 }));
        assert_eq!(InputKind::Individual.read("1.1.300"), Err(InputProblem::NotAnAddress));
    }
}
