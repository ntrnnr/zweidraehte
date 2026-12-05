//! Encode a KNXnet/IP friendly name for its 30-byte Latin-1 device property.
//!
//! A KNXnet/IP device keeps its friendly name as 30 octets of ISO 8859-1.
//! A project's name is Unicode, so a name with a character beyond Latin-1
//! has to be written some other way. KNX tools then write the whole name in
//! ASCII, by a table that knows a spelling for most characters of the Basic
//! Multilingual Plane (`ä` becomes `ae`, `Ж` becomes `Zh`). A device that
//! was named by one tool should not get another name from the next, so the
//! table here is the same one: Burke's table as the Python port `unidecode`
//! 0.04.7 shipped it, with the sixteen changes Unidecode.NET made to it. The
//! head of `transliteration.tsv` names the sources and their terms.
//!
//! Look up each UTF-16 code unit separately. The table has no surrogate entries, so
//! characters outside the Basic Multilingual Plane contribute no output.

use std::borrow::Cow;
use std::sync::OnceLock;

/// The transliterations of one block of 256 code units.
type Block = Vec<Cow<'static, str>>;

/// A code unit the table cannot spell: the last unit of a block whose row
/// ends one entry short.
///
/// The table's origin fails on such a unit instead of leaving it out, and a
/// name is not quietly written otherwise than the next tool would write it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Unspellable(pub(super) u16);

/// The blocks by their high byte. A high byte without a block has no
/// transliterations at all.
fn blocks() -> &'static [Option<Block>; 256] {
    static BLOCKS: OnceLock<[Option<Block>; 256]> = OnceLock::new();
    BLOCKS.get_or_init(|| {
        let mut blocks = [const { None }; 256];

        for line in include_str!("transliteration.tsv").lines().filter(|line| !line.starts_with('#')) {
            let mut fields = line.split('\t');
            let high = fields.next().and_then(|high| u8::from_str_radix(high, 16).ok());
            let high = high.expect("every row of the shipped table starts with its block");
            blocks[usize::from(high)] = Some(fields.map(unescape).collect());
        }

        blocks
    })
}

/// Use Windows CRLF for a line break in a transliteration table entry.
///
/// A line break in the table is the one of the platform its origin runs
/// on, which for a KNX tool is carriage return and line feed.
fn unescape(field: &'static str) -> Cow<'static, str> {
    if !field.contains('\\') {
        return Cow::Borrowed(field);
    }

    let mut text = String::with_capacity(field.len());
    let mut characters = field.chars();

    while let Some(character) = characters.next() {
        if character != '\\' {
            text.push(character);

            continue;
        }

        match characters.next() {
            Some('n') => text.push_str("\r\n"),
            Some(escaped) => text.push(escaped),
            None => text.push(character),
        }
    }

    Cow::Owned(text)
}

/// Transliterate the entire name, including Latin-1 characters, when the name
/// requires ASCII fallback.
///
/// Every character is replaced, also those Latin-1 has: a name is written
/// either as it is or in ASCII throughout, never half and half.
pub(super) fn transliterate(name: &str) -> Result<String, Unspellable> {
    let blocks = blocks();
    let mut ascii = String::with_capacity(name.len() * 2);
    for unit in name.encode_utf16() {
        // ASCII stands for itself and is never looked up.
        if let Ok(character @ 0..0x80) = u8::try_from(unit) {
            ascii.push(char::from(character));

            continue;
        }

        let Some(block) = &blocks[usize::from(unit >> 8)] else { continue };

        ascii.push_str(block.get(usize::from(unit & 0xFF)).ok_or(Unspellable(unit))?);
    }

    Ok(ascii)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_spelled_in_ascii_throughout() {
        assert_eq!(transliterate("Raum 1").as_deref(), Ok("Raum 1"));

        // Latin-1 letters are respelled with the rest.
        assert_eq!(transliterate("Küche Ж").as_deref(), Ok("Kueche Zh"));
        assert_eq!(transliterate("日本語 Raum").as_deref(), Ok("Ri Ben Yu  Raum"));
        assert_eq!(transliterate("10 €").as_deref(), Ok("10 EU"));
    }

    #[test]
    fn what_the_table_has_no_block_for_is_left_out() {
        // A character outside the plane is two surrogates, which have none.
        assert_eq!(transliterate("x\u{1F600}y").as_deref(), Ok("xy"));

        // Block A8h (Phags-pa) is not in the table.
        assert_eq!(transliterate("a\u{A840}b").as_deref(), Ok("ab"));
    }

    #[test]
    fn a_line_separator_is_a_line_break_of_the_tools_platform() {
        assert_eq!(transliterate("a\u{2028}b").as_deref(), Ok("a\r\nb"));
        assert_eq!(transliterate("a\u{2029}b").as_deref(), Ok("a\r\n\r\nb"));
    }

    #[test]
    fn the_last_unit_of_a_short_block_cannot_be_spelled() {
        // Block 04h ends at 04FEh.
        assert_eq!(transliterate("\u{04FE}").as_deref(), Ok("[?]"));
        assert_eq!(transliterate("a\u{04FF}"), Err(Unspellable(0x04FF)));

        // Block 01h is complete.
        assert!(transliterate("\u{01FF}").is_ok());
    }

    /// The shape the table was shipped in: 182 blocks, 43 of them one entry
    /// short, and nothing but printable ASCII and line breaks in it.
    #[test]
    fn the_shipped_table_has_the_shape_of_its_origin() {
        let blocks = blocks();
        let present: Vec<_> = blocks.iter().flatten().collect();

        assert_eq!(present.len(), 182);
        assert_eq!(present.iter().filter(|block| block.len() == 255).count(), 43);
        assert!(present.iter().all(|block| matches!(block.len(), 255 | 256)));
        assert!(
            present
                .iter()
                .flat_map(|block| block.iter())
                .all(|text| text.chars().all(|c| matches!(c, ' '..='~' | '\r' | '\n')))
        );
    }
}
