//! Fields as text.

use std::fmt::{self, Display, Formatter, Write};

use crate::field::{BitRange, Dissection, Field, FieldValue, SourceKind};

impl Display for Dissection {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        for layer in &self.layers {
            self.write_field(f, layer, 0)?;
        }

        for finding in &self.findings {
            write!(f, "! {}", finding.kind)?;
            if let Some(at) = finding.at {
                write!(f, " [{}]", self.position(at))?;
            }
            writeln!(f)?;
        }

        Ok(())
    }
}

impl Dissection {
    /// The bits of an innermost field that shares its octets with others, with
    /// a dot for every bit that is not its own. Those of a secret are not told.
    pub fn shown_bits(&self, field: &Field) -> Option<impl Display> {
        let at = field.at.filter(|at| field.children.is_empty() && !at.is_whole_octets())?;

        Some(Bits { octets: &self.sources[at.source].octets, at, is_hidden: field.is_secret })
    }

    fn position(&self, at: BitRange) -> impl Display {
        Position { kind: self.sources[at.source].kind, at }
    }

    fn write_field(&self, f: &mut Formatter<'_>, field: &Field, depth: usize) -> fmt::Result {
        write!(f, "{:1$}", "", depth * 2)?;

        if let Some(bits) = self.shown_bits(field) {
            write!(f, "{bits} ")?;
        }

        f.write_str(&field.label)?;
        if field.value != FieldValue::None {
            write!(f, ": {}", field.shown_value())?;
        }
        if let Some(at) = field.at {
            write!(f, " [{}]", self.position(at))?;
        }
        writeln!(f)?;

        field.children.iter().try_for_each(|child| self.write_field(f, child, depth + 1))
    }
}

impl Field {
    /// The value as text, or dots for a secret one.
    ///
    /// This is a method of the field and not of its value, as hexadecimal
    /// numbers are written with all digits that the width of the field has.
    pub fn shown_value(&self) -> impl Display {
        ShownValue { field: self, is_hidden: self.is_secret }
    }

    /// The same with a secret in clear text, for somebody who asked for it.
    pub fn revealed_value(&self) -> impl Display {
        ShownValue { field: self, is_hidden: false }
    }

    /// Digits of a hexadecimal number.
    fn hex_width(&self) -> usize {
        self.at.map_or(0, |at| at.len.div_ceil(4))
    }
}

struct ShownValue<'a> {
    field: &'a Field,
    is_hidden: bool,
}

impl Display for ShownValue<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        if self.is_hidden {
            return f.write_str("••••••••");
        }

        let width = self.field.hex_width();
        match &self.field.value {
            FieldValue::None => Ok(()),
            FieldValue::Number(number) => write!(f, "{number}"),
            FieldValue::Hex(number) => write!(f, "0x{number:0width$X}"),
            FieldValue::Named { code, name } => write!(f, "{name} ({code})"),
            FieldValue::NamedHex { code, name } => write!(f, "{name} (0x{code:0width$X})"),
            FieldValue::Individual(address) => write!(f, "{address}"),
            FieldValue::Group(address) => write!(f, "{address}"),
            FieldValue::Octets(octets) => {
                for (index, octet) in octets.iter().enumerate() {
                    let separator = if index == 0 { "" } else { " " };
                    write!(f, "{separator}{octet:02X}")?;
                }

                Ok(())
            }
            FieldValue::Text(text) => f.write_str(text),
        }
    }
}

/// The octets a range touches, such as `6` or `6-7`, or `decrypted 0-1` if they
/// are not those of the frame.
struct Position {
    kind: SourceKind,
    at: BitRange,
}

impl Display for Position {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self.kind {
            SourceKind::Frame => {}
            SourceKind::Reassembled => f.write_str("reassembled ")?,
            SourceKind::Decrypted => f.write_str("decrypted ")?,
        }
        let octets = self.at.octets();

        if octets.len() <= 1 { write!(f, "{}", octets.start) } else { write!(f, "{}-{}", octets.start, octets.end - 1) }
    }
}

/// The octets of a range in binary, with a dot for every bit outside of it.
struct Bits<'a> {
    octets: &'a [u8],
    at: BitRange,
    is_hidden: bool,
}

impl Display for Bits<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let octets = self.at.octets();

        for bit in octets.start * 8..octets.end * 8 {
            if bit % 4 == 0 && bit != octets.start * 8 {
                f.write_char(' ')?;
            }

            let is_inside = (self.at.start..self.at.end()).contains(&bit);
            let is_set = self.octets[bit / 8] >> (7 - bit % 8) & 1 == 1;
            f.write_char(match (is_inside, self.is_hidden, is_set) {
                (false, ..) => '.',
                (true, true, _) => '?',
                (true, false, true) => '1',
                (true, false, false) => '0',
            })?;
        }

        Ok(())
    }
}
