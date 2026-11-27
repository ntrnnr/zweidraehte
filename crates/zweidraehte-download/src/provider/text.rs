//! The octets of a text parameter.
//!
//! A device holds a text in the encoding its program was written for. The
//! program names that encoding, or names none and leaves it to the code
//! page of the project the device is configured in; a project that sets
//! none leaves it to the machine its tool runs on, which for the tools
//! these products were tested with is a Windows code page.
//!
//! Five encodings cover every known product: UTF-8, US-ASCII, ISO 8859-1,
//! ISO 8859-15 and Windows-1252. The one-octet ones are small tables over
//! ISO 8859-1, so they are written out here instead of bringing a
//! dependency for all the encodings nobody names.
//!
//! A text longer than its field loses whole characters from its end until
//! it fits. A program may ask for a terminating zero; its field then holds
//! one octet less of text.

use zweidraehte_ets_files::product::{ProductProgrammingOptions, TextParameterEncodingSelector};

/// An encoding a text parameter can be stored in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum TextEncoding {
    Utf8,
    UsAscii,
    /// ISO 8859-1.
    Latin1,
    /// ISO 8859-15: ISO 8859-1 with the euro sign and seven letters in the
    /// place of eight symbols.
    Latin9,
    /// Windows-1252, the default text encoding for a project that does not specify a
    /// code page.
    #[default]
    Windows1252,
}

/// The characters ISO 8859-15 has where ISO 8859-1 has others, by octet.
const LATIN9: [(u8, char); 8] =
    [(0xA4, '€'), (0xA6, 'Š'), (0xA8, 'š'), (0xB4, 'Ž'), (0xB8, 'ž'), (0xBC, 'Œ'), (0xBD, 'œ'), (0xBE, 'Ÿ')];

/// The characters Windows-1252 has in 80h..=9Fh, where ISO 8859-1 has
/// control characters. The five octets it leaves undefined (81h, 8Dh, 8Fh,
/// 90h, 9Dh) stay the control characters of that number.
const WINDOWS_1252: [(u8, char); 27] = [
    (0x80, '€'),
    (0x82, '‚'),
    (0x83, 'ƒ'),
    (0x84, '„'),
    (0x85, '…'),
    (0x86, '†'),
    (0x87, '‡'),
    (0x88, 'ˆ'),
    (0x89, '‰'),
    (0x8A, 'Š'),
    (0x8B, '‹'),
    (0x8C, 'Œ'),
    (0x8E, 'Ž'),
    (0x91, '‘'),
    (0x92, '’'),
    (0x93, '“'),
    (0x94, '”'),
    (0x95, '•'),
    (0x96, '–'),
    (0x97, '—'),
    (0x98, '˜'),
    (0x99, '™'),
    (0x9A, 'š'),
    (0x9B, '›'),
    (0x9C, 'œ'),
    (0x9E, 'ž'),
    (0x9F, 'Ÿ'),
];

/// Replacement for a character the selected encoding cannot represent.
// TODO: the tools the products were tested with first try a similar
// character (a plain letter for an accented one) before they give up on
// one. No known product's text meets the difference.
const NO_SUCH_CHARACTER: u8 = b'?';

impl TextEncoding {
    /// The encoding a program names, by the names programs use. `None` for
    /// a name that is none of the five.
    pub fn named(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "utf-8" => Some(Self::Utf8),
            "us-ascii" => Some(Self::UsAscii),
            "iso-8859-1" => Some(Self::Latin1),
            "iso-8859-15" => Some(Self::Latin9),
            "windows-1252" => Some(Self::Windows1252),
            _ => None,
        }
    }

    /// The octet of `character` in a one-octet encoding.
    fn octet(self, character: char) -> u8 {
        let code = u32::from(character);
        let in_table =
            |table: &[(u8, char)]| table.iter().find(|(_, other)| *other == character).map(|(octet, _)| *octet);

        let octet = match self {
            Self::Utf8 => unreachable!("UTF-8 is not a one-octet encoding"),
            Self::UsAscii => u8::try_from(code).ok().filter(u8::is_ascii),
            Self::Latin1 => u8::try_from(code).ok(),
            // A character the table replaced is gone from the encoding.
            Self::Latin9 => in_table(&LATIN9).or_else(|| {
                u8::try_from(code).ok().filter(|octet| LATIN9.iter().all(|(replaced, _)| replaced != octet))
            }),
            Self::Windows1252 => in_table(&WINDOWS_1252).or_else(|| {
                u8::try_from(code).ok().filter(|octet| WINDOWS_1252.iter().all(|(replaced, _)| replaced != octet))
            }),
        };

        octet.unwrap_or(NO_SUCH_CHARACTER)
    }

    /// `text` in this encoding.
    pub fn encode(self, text: &str) -> Vec<u8> {
        match self {
            Self::Utf8 => text.as_bytes().to_vec(),
            _ => text.chars().map(|character| self.octet(character)).collect(),
        }
    }

    /// The text `octets` are in this encoding: [`Self::encode`] the other
    /// way. Octets that are no character of the encoding become the
    /// replacement character, U+FFFD.
    pub fn decode(self, octets: &[u8]) -> String {
        let from_table = |table: &[(u8, char)], octet: u8| {
            table.iter().find(|(replaced, _)| *replaced == octet).map_or(char::from(octet), |(_, character)| *character)
        };

        match self {
            Self::Utf8 => String::from_utf8_lossy(octets).into_owned(),
            Self::UsAscii => octets
                .iter()
                .map(|octet| if octet.is_ascii() { char::from(*octet) } else { char::REPLACEMENT_CHARACTER })
                .collect(),
            // An octet of ISO 8859-1 is the character of that number.
            Self::Latin1 => octets.iter().map(|octet| char::from(*octet)).collect(),
            Self::Latin9 => octets.iter().map(|octet| from_table(&LATIN9, *octet)).collect(),
            Self::Windows1252 => octets.iter().map(|octet| from_table(&WINDOWS_1252, *octet)).collect(),
        }
    }
}

/// How a program's text parameters are stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TextRule {
    pub encoding: TextEncoding,
    /// Whether a zero follows the text, which takes one octet of the field.
    pub zero_terminate: bool,
}

impl TextRule {
    /// The rule of a program with `options` in a project of code page
    /// `project`.
    ///
    /// The program's own encoding goes first unless the program hands the
    /// choice to the project; a program that names none has left it to the
    /// project as well.
    pub fn of(options: &ProductProgrammingOptions, project: TextEncoding) -> Result<Self, String> {
        let named = match options.text_parameter_encoding() {
            Some(name) => {
                Some(TextEncoding::named(name).ok_or_else(|| format!("text encoding {name:?} is not supported"))?)
            }
            None => None,
        };

        let encoding = match options.text_parameter_encoding_selector().value {
            TextParameterEncodingSelector::ProjectCodePage => project,
            // TODO: the machine's own code page is asked for here, which a
            // program does by naming no encoding; none is known that names
            // one beside it.
            TextParameterEncodingSelector::WindowsAnsiCodePage
            | TextParameterEncodingSelector::TextParameterEncodingCodePage => named.unwrap_or(project),
            TextParameterEncodingSelector::Unknown(selector) => {
                return Err(format!("text encoding selector {selector:?} is not supported"));
            }
        };

        Ok(Self { encoding, zero_terminate: options.text_parameter_zero_terminate().value })
    }

    /// The field of `width` octets that holds `text`: its octets, cut back
    /// by whole characters until they and the terminator fit, and zeros
    /// after them.
    pub fn field(self, text: &str, width: usize) -> Vec<u8> {
        let room = width.saturating_sub(usize::from(self.zero_terminate));
        let mut kept = text;

        let mut octets = self.encoding.encode(kept);

        // A text that fits nowhere ends up empty, and an empty one is
        // stored as a field of zeros.
        while octets.len() > room {
            let Some((last, _)) = kept.char_indices().next_back() else { break };

            kept = &kept[..last];
            octets = self.encoding.encode(kept);
        }

        octets.resize(width, 0);

        octets
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_encoding_has_its_own_octets_for_the_same_text() {
        let text = "Küche 5€";

        assert_eq!(TextEncoding::Utf8.encode(text), "Küche 5€".as_bytes());
        assert_eq!(TextEncoding::UsAscii.encode(text), b"K?che 5?");
        assert_eq!(TextEncoding::Latin1.encode(text), b"K\xFCche 5?");
        assert_eq!(TextEncoding::Latin9.encode(text), b"K\xFCche 5\xA4");
        assert_eq!(TextEncoding::Windows1252.encode(text), b"K\xFCche 5\x80");
    }

    #[test]
    fn octets_are_read_back_as_the_text_they_were_written_from() {
        let text = "Küche 5€ Šœ";

        for encoding in [TextEncoding::Utf8, TextEncoding::Latin9, TextEncoding::Windows1252] {
            assert_eq!(encoding.decode(&encoding.encode(text)), text, "{encoding:?}");
        }

        assert_eq!(TextEncoding::Latin1.decode(b"K\xFCche"), "Küche");

        // What an encoding has no character for is marked, not guessed.
        assert_eq!(TextEncoding::UsAscii.decode(b"K\xFCche"), "K\u{FFFD}che");
        assert_eq!(TextEncoding::Utf8.decode(b"K\xFCche"), "K\u{FFFD}che");

        // The octets Windows-1252 leaves undefined stay control characters.
        assert_eq!(TextEncoding::Windows1252.decode(&[0x81]), "\u{81}");
    }

    #[test]
    fn a_character_a_table_replaced_is_gone_from_the_encoding() {
        // ISO 8859-15 gave the currency sign's octet to the euro sign.
        assert_eq!(TextEncoding::Latin1.encode("¤"), [0xA4]);
        assert_eq!(TextEncoding::Latin9.encode("¤"), [b'?']);

        // Windows-1252 has letters where ISO 8859-1 has control characters,
        // and keeps the five control characters it has no letter for.
        assert_eq!(TextEncoding::Windows1252.encode("\u{80}"), [b'?']);
        assert_eq!(TextEncoding::Windows1252.encode("\u{81}"), [0x81]);
        assert_eq!(TextEncoding::Latin1.encode("\u{80}"), [0x80]);
    }

    #[test]
    fn encodings_are_named_as_programs_name_them() {
        assert_eq!(TextEncoding::named("utf-8"), Some(TextEncoding::Utf8));
        assert_eq!(TextEncoding::named("UTF-8"), Some(TextEncoding::Utf8));
        assert_eq!(TextEncoding::named("iso-8859-1"), Some(TextEncoding::Latin1));
        assert_eq!(TextEncoding::named("iso-8859-15"), Some(TextEncoding::Latin9));
        assert_eq!(TextEncoding::named("us-ascii"), Some(TextEncoding::UsAscii));
        assert_eq!(TextEncoding::named("windows-1252"), Some(TextEncoding::Windows1252));
        assert_eq!(TextEncoding::named("shift_jis"), None);
    }

    #[test]
    fn a_text_loses_whole_characters_until_it_fits_its_field() {
        let utf8 = TextRule { encoding: TextEncoding::Utf8, zero_terminate: false };

        // Two octets a character: the third does not fit a field of five.
        assert_eq!(utf8.field("äöü", 5), [0xC3, 0xA4, 0xC3, 0xB6, 0x00]);
        assert_eq!(utf8.field("ab", 4), [b'a', b'b', 0, 0]);
        assert_eq!(utf8.field("abcdef", 4), *b"abcd");
        assert_eq!(utf8.field("", 2), [0, 0]);

        // One octet a character in a one-octet encoding.
        let latin1 = TextRule { encoding: TextEncoding::Latin1, zero_terminate: false };
        assert_eq!(latin1.field("äöü", 5), [0xE4, 0xF6, 0xFC, 0x00, 0x00]);
    }

    #[test]
    fn a_terminating_zero_takes_an_octet_of_the_field() {
        let terminated = TextRule { encoding: TextEncoding::Latin1, zero_terminate: true };

        assert_eq!(terminated.field("abcd", 4), [b'a', b'b', b'c', 0]);
        assert_eq!(terminated.field("ab", 4), [b'a', b'b', 0, 0]);

        // A field of one octet holds the zero alone.
        assert_eq!(terminated.field("a", 1), [0]);
    }
}
