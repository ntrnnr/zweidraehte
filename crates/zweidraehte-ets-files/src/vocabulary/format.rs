//! How the octets of a value are to be read and written, as a Master Data
//! document describes it for each datapoint subtype.
//!
//! One decoder for the description replaces code for every type, and also
//! knows the types that a newer document adds. The same goes for the encoder.
//!
//! Whether a number is within the limits of its type is not checked, as the
//! documents do not state them for every type. It only has to fit its bits.

use std::collections::BTreeMap;
use std::fmt;
use std::ops::Range;

use serde::Deserialize;
use zweidraehte_proto::dpt::KnxFloat16;

/// The parts of a value, from its highest bit on.
#[derive(Debug, Clone, PartialEq)]
pub struct Format {
    parts: Vec<Part>,
}

/// One part of a [`Format`].
#[derive(Debug, Clone, PartialEq)]
struct Part {
    /// Empty where the document gives none, as for most values of one part.
    name: String,
    /// The number of bits, or the most there can be of a text that has no
    /// fixed length.
    width: usize,
    kind: Kind,
}

#[derive(Debug, Clone, PartialEq)]
enum Kind {
    Bit { cleared: String, set: String },
    Integer { is_signed: bool, unit: String, coefficient: Option<f64> },
    Float { unit: String },
    Enumeration(BTreeMap<u64, String>),
    Text { encoding: Encoding, has_fixed_length: bool },
    Reserved,
}

/// The characters of a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Ascii,
    /// ISO 8859-1, where each octet is the character of that number.
    Latin1,
    Utf8,
}

/// A part of a value that was read.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct DecodedPart<'a> {
    /// What the document calls it, or nothing.
    pub name: &'a str,
    /// Its bits, counted from the highest bit of the value.
    pub bits: Range<usize>,
    pub content: Content<'a>,
}

/// What a part of a value says. Its `Display` is for people to read, with the
/// unit.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Content<'a> {
    Bit {
        is_set: bool,
        text: &'a str,
    },
    /// With as many decimals as the encoding can tell apart.
    Number {
        value: String,
        unit: &'a str,
    },
    /// The value that says that there is none.
    Invalid,
    Enumeration {
        code: u64,
        /// `None` for a code that the document does not list.
        text: Option<&'a str>,
    },
    Text(String),
    Reserved(u64),
}

/// The value has another length than its data type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the value does not have the length of its data type")]
pub struct WrongLength;

/// What a part of a value takes to be written.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct InputPart<'a> {
    /// What the document calls it, or nothing.
    pub name: &'a str,
    pub input: Input<'a>,
}

/// What can be entered for a part of a value.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Input<'a> {
    /// One of these codes, each with what it means.
    Choice(Vec<(u64, &'a str)>),
    Number {
        unit: &'a str,
    },
    /// A text of no more than so many octets.
    Text {
        octets: usize,
    },
}

/// A value as a telegram carries it. Exhaustive by design: these are the two
/// ways a group service has for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodedValue {
    /// Up to 6 bits, which share an octet with the service.
    Short(u8),
    Octets(Vec<u8>),
}

/// What was entered is no value of the type.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("part {} of the value: {problem}", part + 1)]
#[non_exhaustive]
pub struct EncodeError {
    /// Which of the [`inputs`](Format::inputs) it is about.
    pub part: usize,
    pub problem: EntryProblem,
}

/// What is wrong with the text entered for a part.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EntryProblem {
    #[error("it is not a number")]
    NoNumber,
    #[error("it is not between {lowest} and {highest}")]
    OutOfRange { lowest: String, highest: String },
    #[error("it is longer than {octets} octets")]
    TooLong { octets: usize },
    #[error("the data type has no {0:?}")]
    Character(char),
}

impl Format {
    /// What there is to enter for a value, in the order of its parts.
    pub fn inputs(&self) -> Vec<InputPart<'_>> {
        let entered = self.parts.iter().filter(|part| part.kind != Kind::Reserved);

        entered.map(|part| InputPart { name: &part.name, input: part.input() }).collect()
    }

    /// Write the value that was `entered`, with a text for each of the
    /// [`inputs`](Self::inputs): a code, a number without its unit, or a text.
    /// One that is missing counts as empty. What is reserved becomes 0.
    ///
    /// # Errors
    ///
    /// The first text that says nothing the type can have.
    pub fn encode(&self, entered: &[impl AsRef<str>]) -> Result<EncodedValue, EncodeError> {
        let mut index = 0;
        let mut octets = Vec::new();
        // The bits of the last octet that are not full yet.
        let (mut open, mut open_bits) = (0u8, 0);

        for part in &self.parts {
            let mut text = "0";
            let at = index;
            if part.kind != Kind::Reserved {
                text = entered.get(at).map_or("", AsRef::as_ref);
                index += 1;
            }
            let problem = |problem| EncodeError { part: at, problem };

            if let Kind::Text { encoding, has_fixed_length } = part.kind {
                octets.extend(write_text(text, encoding, has_fixed_length, part.width / 8).map_err(problem)?);
                continue;
            }

            let raw = part.write(text).map_err(problem)?;
            for bit in (0..part.width).rev() {
                open = open << 1 | (raw >> bit & 1) as u8;
                open_bits += 1;

                if open_bits == 8 {
                    octets.push(std::mem::take(&mut open));
                    open_bits = 0;
                }
            }
        }

        // The other way around in `decode_short`.
        Ok(if self.width() <= 6 { EncodedValue::Short(open) } else { EncodedValue::Octets(octets) })
    }

    /// What to enter for the value that was read into `parts`. Something that
    /// cannot be entered is empty, such as an invalid number.
    pub fn as_entered(&self, parts: &[DecodedPart<'_>]) -> Vec<String> {
        let entered = parts.iter().filter_map(|part| match &part.content {
            Content::Bit { is_set, .. } => Some(u8::from(*is_set).to_string()),
            Content::Number { value, .. } => Some(value.clone()),
            Content::Enumeration { code, .. } => Some(code.to_string()),
            Content::Text(text) => Some(text.clone()),
            Content::Invalid => Some(String::new()),
            Content::Reserved(_) => None,
        });

        entered.collect()
    }

    /// Read a value that has octets of its own.
    ///
    /// # Errors
    ///
    /// [`WrongLength`] if the type has more or fewer octets, or is one that
    /// shares an octet with the service.
    pub fn decode(&self, octets: &[u8]) -> Result<Vec<DecodedPart<'_>>, WrongLength> {
        let width = octets.len() * 8;
        let is_right = match self.parts.last() {
            Some(Part { kind: Kind::Text { has_fixed_length: false, .. }, .. }) => width <= self.width(),
            _ => width == self.width(),
        };

        if is_right && !octets.is_empty() { Ok(self.read(octets, 0, width)) } else { Err(WrongLength) }
    }

    /// Read a value of up to 6 bits, which shares an octet with the service.
    ///
    /// # Errors
    ///
    /// [`WrongLength`] if the type is a longer one, or if bits are set that it
    /// does not have.
    pub fn decode_short(&self, value: u8) -> Result<Vec<DecodedPart<'_>>, WrongLength> {
        let width = self.width();

        if width > 6 || value >> width != 0 {
            return Err(WrongLength);
        }

        Ok(self.read(&[value], 8 - width, 8))
    }

    fn width(&self) -> usize {
        self.parts.iter().map(|part| part.width).sum()
    }

    /// Read the parts from the bits between `start` and `end`.
    fn read(&self, octets: &[u8], start: usize, end: usize) -> Vec<DecodedPart<'_>> {
        let mut at = start;

        self.parts
            .iter()
            .map(|part| {
                let bits = at..(at + part.width).min(end);
                at = bits.end;

                DecodedPart {
                    name: &part.name,
                    content: part.read(octets, bits.clone()),
                    bits: bits.start - start..bits.end - start,
                }
            })
            .collect()
    }
}

impl Part {
    fn read(&self, octets: &[u8], bits: Range<usize>) -> Content<'_> {
        if let Kind::Text { encoding, .. } = self.kind {
            return Content::Text(read_text(&octets[bits.start / 8..bits.end / 8], encoding));
        }
        let raw = read_bits(octets, bits);

        match &self.kind {
            Kind::Bit { cleared, set } => Content::Bit { is_set: raw != 0, text: if raw != 0 { set } else { cleared } },
            Kind::Integer { is_signed, unit, coefficient } => {
                // Moved up to the sign of the widest integer and back again.
                let unused = 64 - self.width;
                let integer =
                    if *is_signed { i128::from((raw << unused).cast_signed() >> unused) } else { i128::from(raw) };
                let value = match coefficient {
                    Some(coefficient) => scaled(integer, *coefficient),
                    None => integer.to_string(),
                };

                Content::Number { value, unit }
            }
            Kind::Float { .. } if self.width == 16 && raw == u64::from(KnxFloat16::INVALID) => Content::Invalid,
            Kind::Float { unit } if self.width == 16 => {
                let float = KnxFloat16::from_raw(raw as u16);

                Content::Number { value: (f64::from(float.hundredths()) / 100.0).to_string(), unit }
            }
            Kind::Float { unit } => Content::Number { value: f32::from_bits(raw as u32).to_string(), unit },
            Kind::Enumeration(texts) => Content::Enumeration { code: raw, text: texts.get(&raw).map(String::as_str) },
            Kind::Text { .. } => unreachable!("a text was read above"),
            Kind::Reserved => Content::Reserved(raw),
        }
    }

    fn input(&self) -> Input<'_> {
        match &self.kind {
            Kind::Bit { cleared, set } => Input::Choice(vec![(0, cleared), (1, set)]),
            Kind::Enumeration(texts) => {
                Input::Choice(texts.iter().map(|(code, text)| (*code, text.as_str())).collect())
            }
            Kind::Integer { unit, .. } | Kind::Float { unit } => Input::Number { unit },
            Kind::Text { .. } => Input::Text { octets: self.width / 8 },
            Kind::Reserved => unreachable!("nothing is entered for it"),
        }
    }

    /// The bits for what was entered. A text has no such.
    fn write(&self, text: &str) -> Result<u64, EntryProblem> {
        // The comma is what a German keyboard has beside its digits.
        let text = text.trim().replace(',', ".");
        let mask = u64::MAX >> (64 - self.width);

        match &self.kind {
            Kind::Bit { .. } | Kind::Enumeration(_) | Kind::Reserved => {
                let code = text.parse::<u64>().map_err(|_| EntryProblem::NoNumber)?;

                if code <= mask { Ok(code) } else { Err(out_of_range(0, mask)) }
            }
            Kind::Integer { is_signed, coefficient, .. } => {
                let (lowest, highest) = if *is_signed {
                    (-(1i128 << (self.width - 1)), (1i128 << (self.width - 1)) - 1)
                } else {
                    (0, i128::from(mask))
                };
                let integer = match coefficient {
                    // Not over a floating-point number, which has fewer digits.
                    None => text.parse::<i128>().map_err(|_| EntryProblem::NoNumber)?,
                    // One that is too large ends up at the limit of the integer.
                    Some(coefficient) => (parse_finite(&text)? / coefficient).round() as i128,
                };

                if (lowest..=highest).contains(&integer) {
                    // A negative one has all the bits above its sign set.
                    return Ok(integer as u64 & mask);
                }
                Err(match coefficient {
                    None => out_of_range(lowest, highest),
                    Some(coefficient) => out_of_range(scaled(lowest, *coefficient), scaled(highest, *coefficient)),
                })
            }
            Kind::Float { .. } if self.width == 16 => {
                // A number that is too large ends up at the limit of the
                // integer, which is too large as well.
                let hundredths = (parse_finite(&text)? * 100.0).round() as i32;
                let float = KnxFloat16::from_hundredths(hundredths);

                // The highest one of all stands for invalid data.
                float.map(|float| float.as_raw().into()).ok_or_else(|| out_of_range("-671088.64", "670433.28"))
            }
            Kind::Float { .. } => {
                let float = parse_finite(&text)? as f32;

                if float.is_finite() { Ok(float.to_bits().into()) } else { Err(out_of_range(f32::MIN, f32::MAX)) }
            }
            Kind::Text { .. } => unreachable!("a text is written in octets"),
        }
    }
}

fn parse_finite(text: &str) -> Result<f64, EntryProblem> {
    text.parse::<f64>().ok().filter(|number| number.is_finite()).ok_or(EntryProblem::NoNumber)
}

fn out_of_range(lowest: impl fmt::Display, highest: impl fmt::Display) -> EntryProblem {
    EntryProblem::OutOfRange { lowest: lowest.to_string(), highest: highest.to_string() }
}

/// The octets of `text`, of which there may be `limit`.
fn write_text(text: &str, encoding: Encoding, has_fixed_length: bool, limit: usize) -> Result<Vec<u8>, EntryProblem> {
    // A zero ends a text, so there can be none in it.
    let is_known = |character: &char| match encoding {
        Encoding::Ascii => ('\u{1}'..='\u{7F}').contains(character),
        Encoding::Latin1 => ('\u{1}'..='\u{FF}').contains(character),
        Encoding::Utf8 => *character != '\0',
    };
    if let Some(unknown) = text.chars().find(|character| !is_known(character)) {
        return Err(EntryProblem::Character(unknown));
    }

    let mut octets = match encoding {
        Encoding::Utf8 => text.as_bytes().to_vec(),
        // The number of each character was found to fit an octet.
        Encoding::Ascii | Encoding::Latin1 => text.chars().map(|character| character as u8).collect(),
    };
    // One without a fixed length ends with a zero (03/07/02 §3.24, §3.27).
    if !has_fixed_length {
        octets.push(0);
    }
    if octets.len() > limit {
        return Err(EntryProblem::TooLong { octets: limit - usize::from(!has_fixed_length) });
    }
    if has_fixed_length {
        octets.resize(limit, 0);
    }

    Ok(octets)
}

/// `integer` times `coefficient`, with the decimals that tell it from its
/// neighbours: 128 times 0.3921566 is 50.2, and not 50.1960448.
fn scaled(integer: i128, coefficient: f64) -> String {
    let decimals = (-coefficient.log10()).ceil().max(0.0) as usize;

    format!("{:.decimals$}", integer as f64 * coefficient)
}

/// The characters up to the first zero, which fills up a text that is shorter
/// than its type.
fn read_text(octets: &[u8], encoding: Encoding) -> String {
    let octets = octets.split(|octet| *octet == 0).next().unwrap_or_default();

    match encoding {
        Encoding::Utf8 => String::from_utf8_lossy(octets).into_owned(),
        // A device may send more than ASCII although its type has no more.
        Encoding::Ascii | Encoding::Latin1 => octets.iter().map(|octet| char::from(*octet)).collect(),
    }
}

/// Up to 64 bits, counted from the highest bit of the first octet.
fn read_bits(octets: &[u8], bits: Range<usize>) -> u64 {
    bits.fold(0, |value, bit| value << 1 | u64::from(octets[bit / 8] >> (7 - bit % 8) & 1))
}

impl fmt::Display for Content<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bit { text, .. } => f.write_str(text),
            Self::Number { value, unit: "" } => f.write_str(value),
            Self::Number { value, unit } => write!(f, "{value} {unit}"),
            Self::Invalid => f.write_str("invalid"),
            Self::Enumeration { text: Some(text), .. } => f.write_str(text),
            Self::Enumeration { code, text: None } => write!(f, "{code}"),
            Self::Text(text) => f.write_str(text),
            Self::Reserved(value) => write!(f, "0x{value:X}"),
        }
    }
}

// ================================================================================
// Reading the description
// ================================================================================

/// The `Format` element. What is in it stands in the order of the bits.
///
/// The document has translations for nine of its texts only, which are not
/// used: a value would be half translated.
#[derive(Default, Deserialize)]
pub(super) struct FormatElement {
    #[serde(rename = "$value", default)]
    parts: Vec<PartElement>,
}

#[derive(Clone, Deserialize)]
enum PartElement {
    Bit(BitElement),
    UnsignedInteger(NumberElement),
    SignedInteger(NumberElement),
    Float(NumberElement),
    Enumeration(EnumerationElement),
    String(StringElement),
    Reserved(ReservedElement),
    RefType(ReferenceElement),
    /// One that no document has had so far. It makes the format useless, but
    /// not the document.
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Deserialize)]
struct BitElement {
    #[serde(rename = "@Id", default)]
    id: String,
    #[serde(rename = "@Name", default)]
    name: String,
    #[serde(rename = "@Cleared", default)]
    cleared: String,
    #[serde(rename = "@Set", default)]
    set: String,
}

#[derive(Clone, Deserialize)]
struct NumberElement {
    #[serde(rename = "@Id", default)]
    id: String,
    #[serde(rename = "@Name", default)]
    name: String,
    #[serde(rename = "@Width")]
    width: usize,
    #[serde(rename = "@Unit", default)]
    unit: String,
    #[serde(rename = "@Coefficient")]
    coefficient: Option<f64>,
}

#[derive(Clone, Deserialize)]
struct EnumerationElement {
    #[serde(rename = "@Id", default)]
    id: String,
    #[serde(rename = "@Name", default)]
    name: String,
    #[serde(rename = "@Width")]
    width: usize,
    #[serde(rename = "EnumValue", default)]
    values: Vec<EnumValueElement>,
}

#[derive(Clone, Deserialize)]
struct EnumValueElement {
    #[serde(rename = "@Value")]
    value: u64,
    #[serde(rename = "@Text", default)]
    text: String,
}

#[derive(Clone, Deserialize)]
struct StringElement {
    #[serde(rename = "@Name", default)]
    name: String,
    #[serde(rename = "@Width")]
    width: usize,
    #[serde(rename = "@Encoding", default)]
    encoding: String,
    #[serde(rename = "@VariableLength", default)]
    has_variable_length: bool,
}

#[derive(Clone, Deserialize)]
struct ReservedElement {
    #[serde(rename = "@Width")]
    width: usize,
}

#[derive(Clone, Deserialize)]
struct ReferenceElement {
    #[serde(rename = "@RefId")]
    id: String,
}

impl PartElement {
    fn id(&self) -> Option<&str> {
        match self {
            Self::Bit(bit) => Some(&bit.id),
            Self::UnsignedInteger(number) | Self::SignedInteger(number) | Self::Float(number) => Some(&number.id),
            Self::Enumeration(enumeration) => Some(&enumeration.id),
            Self::String(_) | Self::Reserved(_) | Self::RefType(_) | Self::Unknown => None,
        }
    }

    /// `None` for what cannot be read: an unknown kind, or a width that the
    /// kind does not have.
    fn into_part(self) -> Option<Part> {
        let (name, width, kind) = match self {
            Self::Bit(BitElement { name, cleared, set, .. }) => (name, 1, Kind::Bit { cleared, set }),
            Self::UnsignedInteger(NumberElement { name, width, unit, coefficient, .. }) => {
                (name, width, Kind::Integer { is_signed: false, unit, coefficient })
            }
            Self::SignedInteger(NumberElement { name, width, unit, coefficient, .. }) => {
                (name, width, Kind::Integer { is_signed: true, unit, coefficient })
            }
            Self::Float(NumberElement { name, width: width @ (16 | 32), unit, .. }) => {
                (name, width, Kind::Float { unit })
            }
            Self::Enumeration(EnumerationElement { name, width, values, .. }) => {
                let texts = values.into_iter().map(|value| (value.value, value.text));

                (name, width, Kind::Enumeration(texts.collect()))
            }
            Self::String(StringElement { name, width, encoding, has_variable_length }) => {
                let encoding = match encoding.as_str() {
                    "utf-8" => Encoding::Utf8,
                    "us-ascii" => Encoding::Ascii,
                    _ => Encoding::Latin1,
                };
                let kind = Kind::Text { encoding, has_fixed_length: !has_variable_length };

                return width.is_multiple_of(8).then_some(Part { name, width, kind });
            }
            Self::Reserved(ReservedElement { width }) => (String::new(), width, Kind::Reserved),
            Self::Float(_) | Self::RefType(_) | Self::Unknown => return None,
        };

        (1..=64).contains(&width).then_some(Part { name, width, kind })
    }
}

/// The parts of all formats of a document, as a format can refer to a part of
/// another one.
pub(super) struct Parts(BTreeMap<String, PartElement>);

impl Parts {
    pub(super) fn new<'a>(formats: impl Iterator<Item = &'a FormatElement>) -> Self {
        let parts = formats.flat_map(|format| &format.parts);

        Self(parts.filter_map(|part| Some((part.id()?.to_owned(), part.clone()))).collect())
    }

    /// The format that `element` describes for a type of `size` bits.
    ///
    /// `None` for one that cannot be read, and for one that contradicts the
    /// size: the document of schema 20 has such ones. Showing a value wrongly
    /// is worse than not to show it.
    pub(super) fn resolve(&self, element: FormatElement, size: usize) -> Option<Format> {
        let parts = element.parts.into_iter().map(|part| match part {
            PartElement::RefType(reference) => self.0.get(&reference.id)?.clone().into_part(),
            part => part.into_part(),
        });
        let format = Format { parts: parts.collect::<Option<_>>()? };

        // A text cannot start within an octet, and one without a fixed length
        // can only be the last part.
        let mut at = 0;
        for (index, part) in format.parts.iter().enumerate() {
            if let Kind::Text { has_fixed_length, .. } = part.kind
                && (at % 8 != 0 || !has_fixed_length && index + 1 != format.parts.len())
            {
                return None;
            }
            at += part.width;
        }

        (at == size && at > 0).then_some(format)
    }
}

#[cfg(test)]
mod tests {
    use quickcheck::quickcheck;

    use super::*;
    use crate::vocabulary::Vocabulary;

    /// Types of every kind, written as a document has them.
    fn vocabulary() -> Vocabulary {
        let types = [
            (1, 1, r#"<Bit Id="SWITCH" Cleared="Off" Set="On"/>"#),
            (2, 2, r#"<Bit Cleared="no control" Set="control"/><RefType RefId="SWITCH"/>"#),
            (3, 4, r#"<Bit Cleared="Decrease" Set="Increase"/><UnsignedInteger Name="StepCode" Width="3"/>"#),
            (5, 8, r#"<UnsignedInteger Width="8" Unit="%" Coefficient="0.3921566"/>"#),
            (7, 16, r#"<UnsignedInteger Width="16" Unit="ms" Coefficient="100"/>"#),
            (8, 16, r#"<SignedInteger Width="16" Unit="%" Coefficient="0.01"/>"#),
            (9, 16, r#"<Float Width="16" Unit="°C"/>"#),
            (
                10,
                24,
                r#"<Enumeration Name="Day" Width="3"><EnumValue Value="1" Text="Monday"/></Enumeration>
                <UnsignedInteger Name="Hour" Width="5" Unit="h"/><Reserved Width="2"/>
                <UnsignedInteger Name="Minutes" Width="6" Unit="min"/><Reserved Width="2"/>
                <UnsignedInteger Name="Seconds" Width="6" Unit="s"/>"#,
            ),
            (14, 32, r#"<Float Width="32" Unit="m/s²"/>"#),
            (16, 32, r#"<String Width="32" Encoding="iso-8859-1"/>"#),
            (28, 48, r#"<String Width="48" Encoding="utf-8" VariableLength="true" NullTerminated="true"/>"#),
            (29, 64, r#"<SignedInteger Width="64" Unit="Wh"/>"#),
            // What cannot be read: another size, an unknown part, and a
            // reference to nothing.
            (100, 32, r#"<Float Width="16"/>"#),
            (101, 8, r#"<Colour Width="8"/>"#),
            (102, 1, r#"<RefType RefId="NOTHING"/>"#),
            (103, 0, ""),
        ];
        let types = types.map(|(number, size, format)| {
            format!(
                r#"<DatapointType Id="DPT-{number}" Number="{number}" SizeInBit="{size}"><DatapointSubtypes>
                <DatapointSubtype Id="DPST-{number}-1" Number="1"><Format>{format}</Format></DatapointSubtype>
                </DatapointSubtypes></DatapointType>"#
            )
        });
        let document = format!(
            r#"<KNX xmlns="http://knx.org/xml/project/23"><MasterData Version="1">
            <DatapointTypes>{}</DatapointTypes></MasterData></KNX>"#,
            types.concat()
        );

        document.parse().expect("the document is valid")
    }

    fn describe(parts: Result<Vec<DecodedPart<'_>>, WrongLength>) -> String {
        let Ok(parts) = parts else { return "wrong length".into() };
        let describe = |part: DecodedPart<'_>| format!("{}[{:?}] {}", part.name, part.bits, part.content);

        parts.into_iter().map(describe).collect::<Vec<_>>().join(", ")
    }

    #[test]
    fn values_are_read_as_the_document_describes_them() {
        let vocabulary = vocabulary();
        let format = |id| vocabulary.datapoint_types().find(id).expect("it is defined").format.as_ref();

        for (id, octets, expected) in [
            ("5.001", &[0x80][..], "[0..8] 50.2 %"),
            ("5.001", &[0xFF], "[0..8] 100.0 %"),
            ("7.001", &[0x00, 0x0F], "[0..16] 1500 ms"),
            ("8.001", &[0xFF, 0xFF], "[0..16] -0.01 %"),
            ("9.001", &[0x0C, 0x33], "[0..16] 21.5 °C"),
            ("9.001", &[0x8A, 0x24], "[0..16] -30 °C"),
            ("9.001", &[0x7F, 0xFF], "[0..16] invalid"),
            (
                "10.001",
                &[0x2A, 0x0F, 0x1E],
                "Day[0..3] Monday, Hour[3..8] 10 h, [8..10] 0x0, Minutes[10..16] 15 min, [16..18] 0x0, \
                 Seconds[18..24] 30 s",
            ),
            // A code that the document does not list.
            (
                "10.001",
                &[0xE0, 0, 0],
                "Day[0..3] 7, Hour[3..8] 0 h, [8..10] 0x0, Minutes[10..16] 0 min, [16..18] 0x0, Seconds[18..24] 0 s",
            ),
            ("14.001", &[0x41, 0x1C, 0xF5, 0xC3], "[0..32] 9.81 m/s²"),
            ("16.001", &[b'K', 0xFC, b'c', 0], "[0..32] Küc"),
            ("28.001", &[0xC3, 0xBC, 0], "[0..24] ü"),
            ("29.001", &[0xFF; 8], "[0..64] -1 Wh"),
            ("9.001", &[0x0C], "wrong length"),
            ("9.001", &[], "wrong length"),
            ("1.001", &[1], "wrong length"),
            ("28.001", &[b'a'; 7], "wrong length"),
        ] {
            assert_eq!(describe(format(id).expect("it can be read").decode(octets)), expected, "{id} {octets:02X?}");
        }

        for (id, value, expected) in [
            ("1.001", 1, "[0..1] On"),
            ("2.001", 0b10, "[0..1] control, [1..2] Off"),
            ("3.001", 0b1011, "[0..1] Increase, StepCode[1..4] 3"),
            ("1.001", 2, "wrong length"),
            ("5.001", 1, "wrong length"),
        ] {
            assert_eq!(describe(format(id).expect("it can be read").decode_short(value)), expected, "{id} {value}");
        }

        for id in ["100.001", "101.001", "102.001", "103.001"] {
            assert_eq!(format(id), None, "{id}");
        }
    }

    #[test]
    fn values_are_written_as_the_document_describes_them() {
        let vocabulary = vocabulary();
        let format = |id| vocabulary.datapoint_types().find(id).and_then(|subtype| subtype.format.as_ref());
        let encode = |id, entered: &[&str]| format(id).expect("it can be written").encode(entered);

        for (id, entered, expected) in [
            ("5.001", &["50.2"][..], &[0x80][..]),
            ("5.001", &[" 100 "], &[0xFF]),
            ("7.001", &["1500"], &[0x00, 0x0F]),
            ("8.001", &["-0,01"], &[0xFF, 0xFF]),
            ("9.001", &["21.5"], &[0x0C, 0x33]),
            ("9.001", &["-30"], &[0x8A, 0x24]),
            ("10.001", &["1", "10", "15", "30"], &[0x2A, 0x0F, 0x1E]),
            ("14.001", &["9.81"], &[0x41, 0x1C, 0xF5, 0xC3]),
            ("16.001", &["Küc"], &[b'K', 0xFC, b'c', 0]),
            ("28.001", &["ü"], &[0xC3, 0xBC, 0]),
            ("29.001", &["-1"], &[0xFF; 8]),
        ] {
            assert_eq!(encode(id, entered), Ok(EncodedValue::Octets(expected.to_vec())), "{id} {entered:?}");
        }

        for (id, entered, expected) in
            [("1.001", &["1"][..], 1), ("2.001", &["1", "0"], 0b10), ("3.001", &["1", "3"], 0b1011)]
        {
            assert_eq!(encode(id, entered), Ok(EncodedValue::Short(expected)), "{id} {entered:?}");
        }

        for (id, entered, expected) in [
            ("5.001", &["101"][..], "part 1 of the value: it is not between 0.0 and 100.0"),
            ("5.001", &["1e99"], "part 1 of the value: it is not between 0.0 and 100.0"),
            ("5.001", &["NaN"], "part 1 of the value: it is not a number"),
            ("9.001", &["warm"], "part 1 of the value: it is not a number"),
            ("9.001", &["700000"], "part 1 of the value: it is not between -671088.64 and 670433.28"),
            // It would be the value that says that there is none.
            ("9.001", &["670760.96"], "part 1 of the value: it is not between -671088.64 and 670433.28"),
            ("9.001", &["-1e99"], "part 1 of the value: it is not between -671088.64 and 670433.28"),
            ("10.001", &["1", "32"], "part 2 of the value: it is not between 0 and 31"),
            ("10.001", &["1", "10"], "part 3 of the value: it is not a number"),
            ("14.001", &["1e39"], "part 1 of the value: it is not between"),
            ("16.001", &["Küche"], "part 1 of the value: it is longer than 4 octets"),
            ("16.001", &["5 €"], "part 1 of the value: the data type has no '€'"),
            ("28.001", &["123456"], "part 1 of the value: it is longer than 5 octets"),
            ("29.001", &["9223372036854775808"], "part 1 of the value: it is not between -9223372036854775808 and"),
        ] {
            let error = encode(id, entered).expect_err("it is no value").to_string();
            assert!(error.starts_with(expected), "{id} {entered:?}: {error}");
        }
    }

    /// Reads `octets` and writes what was read. Both have to say the same.
    fn survives(format: &Format, value: &EncodedValue) -> bool {
        let read = |value: &EncodedValue| match value {
            EncodedValue::Short(value) => format.decode_short(*value).ok(),
            EncodedValue::Octets(octets) => format.decode(octets).ok(),
        };
        let says = |value: &EncodedValue| {
            let parts = read(value)?;
            let parts = parts.into_iter().filter(|part| !matches!(part.content, Content::Reserved(_)));

            Some(parts.map(|part| part.content.to_string()).collect::<Vec<_>>())
        };
        // Of another length, or a value that nobody can enter.
        let Some(parts) = read(value) else { return true };
        let Ok(written) = format.encode(&format.as_entered(&parts)) else {
            return parts.iter().any(|part| match &part.content {
                Content::Invalid => true,
                Content::Number { value, .. } => value.parse::<f64>().is_ok_and(|number| !number.is_finite()),
                // What was no UTF-8 takes more octets than before, and one
                // that filled all of them has no room for the zero.
                Content::Text(_) => true,
                _ => false,
            });
        };

        says(&written) == says(value)
    }

    quickcheck! {
        fn what_was_read_can_be_written(octets: Vec<u8>, short: u8) -> bool {
            let vocabulary = vocabulary();
            let mut subtypes = vocabulary.datapoint_types().main_types().iter().flat_map(|main| &main.subtypes);

            subtypes.all(|subtype| {
                let Some(format) = &subtype.format else { return true };
                // Most octets at random would have the wrong length.
                let fitting = octets.iter().copied().chain(std::iter::repeat(short)).take(format.width() / 8);

                survives(format, &EncodedValue::Short(short & 0x3F))
                    && survives(format, &EncodedValue::Octets(fitting.collect()))
            })
        }

        fn no_value_makes_the_decoder_panic(octets: Vec<u8>, short: u8) -> bool {
            let vocabulary = vocabulary();
            let subtypes = vocabulary.datapoint_types().main_types().iter().flat_map(|main| &main.subtypes);

            for format in subtypes.filter_map(|subtype| subtype.format.as_ref()) {
                let _ = describe(format.decode(&octets));
                let _ = describe(format.decode_short(short));
            }

            true
        }
    }

    /// Every type of the documents at hand. They are not in this repository,
    /// so nothing is tested where there are none.
    #[test]
    #[cfg(feature = "master-data-download")]
    fn every_type_of_a_cached_document_can_be_read() {
        for path in crate::master_data::cached_documents() {
            let document = std::fs::read_to_string(&path).expect("the document can be read");
            let vocabulary: Vocabulary = document.parse().expect("the document is valid");

            for main in vocabulary.datapoint_types().main_types() {
                for subtype in &main.subtypes {
                    // Schema 20 says 16 bits for these two, which have 32.
                    if path.ends_with("knx_master_v20.xml") && ["14.1200", "14.1201"].contains(&&*subtype.id()) {
                        assert_eq!(subtype.format, None);
                        continue;
                    }
                    let format = subtype.format.as_ref().unwrap_or_else(|| panic!("{} has a format", subtype.id()));

                    for fill in [0x00, 0xFF, 0x55] {
                        let width = format.width();
                        let parts = if width <= 6 {
                            format.decode_short(fill & ((1 << width) - 1))
                        } else {
                            format.decode(&vec![fill; width / 8])
                        };
                        assert!(parts.is_ok(), "{} of {width} bits", subtype.id());
                    }
                }
            }
        }
    }
}
