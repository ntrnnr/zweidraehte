//! The `Pattern` of a text parameter, an XML Schema regular expression.
//!
//! A product restricts what a text parameter may hold with the pattern
//! language of XML Schema (Part 2, Appendix F), not with the Perl-style
//! language the `regex` crate implements. The two agree on most of the
//! syntax, so a pattern is translated rather than interpreted:
//!
//! - An XML Schema pattern always matches the whole value. The
//!   translation is anchored at both ends.
//! - `^` and `$` are ordinary characters outside a character class.
//! - `.` excludes carriage return as well as line feed.
//! - `\s` means the four XML whitespace characters only, and `\w` means
//!   every character except punctuation, separators and "other"
//!   characters.
//! - `\i` and `\c` are the characters that may start and continue an XML
//!   name; their sets are spelled out from the XML 1.0 (Fifth Edition)
//!   productions `NameStartChar` and `NameChar`.
//! - Class subtraction is written `[a-z-[aeiou]]`; the `regex` crate
//!   writes it `[a-z--[aeiou]]`.
//! - `&` and `~` are ordinary characters inside a class, where the `regex`
//!   crate would read a doubled one as a set operation.
//!
//! Unicode block escapes (`\p{IsBasicLatin}`) have no counterpart in the
//! `regex` crate. A pattern that uses one is refused as unsupported rather
//! than checked approximately.
//! TODO: translate block escapes from the Unicode block table if a product
//! turns out to use them.

use regex::Regex;
use thiserror::Error;

/// The characters that may start an XML name, as a class body.
const NAME_START: &str = r":A-Z_a-z\u{C0}-\u{D6}\u{D8}-\u{F6}\u{F8}-\u{2FF}\u{370}-\u{37D}\u{37F}-\u{1FFF}\u{200C}-\u{200D}\u{2070}-\u{218F}\u{2C00}-\u{2FEF}\u{3001}-\u{D7FF}\u{F900}-\u{FDCF}\u{FDF0}-\u{FFFD}\u{10000}-\u{EFFFF}";

/// The characters that may continue an XML name beyond those that start
/// one, as a class body.
const NAME_REST: &str = r"\-.0-9\u{B7}\u{300}-\u{36F}\u{203F}-\u{2040}";

/// A text parameter's pattern, ready to check values against.
#[derive(Debug, Clone)]
pub(crate) struct TextPattern(Regex);

/// Why a product's pattern cannot be checked.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub(crate) enum TextPatternError {
    #[error("the pattern `{pattern}` uses the Unicode block escape `{escape}`, which cannot be checked")]
    UnsupportedBlock { pattern: String, escape: String },
    #[error("the pattern `{pattern}` is not a valid regular expression: {reason}")]
    Invalid { pattern: String, reason: String },
}

impl TextPattern {
    /// Translate an XML Schema pattern.
    pub(crate) fn new(pattern: &str) -> Result<Self, TextPatternError> {
        let translated = translate(pattern)?;

        Regex::new(&format!(r"\A(?:{translated})\z"))
            .map(Self)
            .map_err(|error| TextPatternError::Invalid { pattern: pattern.to_owned(), reason: error.to_string() })
    }

    /// Whether the whole of `value` matches.
    pub(crate) fn matches(&self, value: &str) -> bool {
        self.0.is_match(value)
    }
}

/// Rewrite the constructs whose meaning differs between the two languages
/// and pass everything else through. Syntax errors are left for the
/// `regex` crate to report.
fn translate(pattern: &str) -> Result<String, TextPatternError> {
    let mut output = String::with_capacity(pattern.len() * 2);
    let mut characters = pattern.chars().peekable();

    // How deep inside character classes the next character is. A class
    // subtraction opens a second level, which XML Schema closes together
    // with the class it subtracts from.
    let mut class_depth = 0usize;

    while let Some(character) = characters.next() {
        let in_class = class_depth > 0;

        match character {
            '\\' => {
                let Some(escaped) = characters.next() else {
                    // A trailing backslash: let the regex compiler refuse it.
                    output.push('\\');
                    break;
                };

                // Inside a class, a class escape becomes a nested class,
                // which the `regex` crate accepts there as well.
                match escaped {
                    'i' => output.push_str(&format!("[{NAME_START}]")),
                    'I' => output.push_str(&format!("[^{NAME_START}]")),
                    'c' => output.push_str(&format!("[{NAME_START}{NAME_REST}]")),
                    'C' => output.push_str(&format!("[^{NAME_START}{NAME_REST}]")),
                    's' => output.push_str(r"[ \t\n\r]"),
                    'S' => output.push_str(r"[^ \t\n\r]"),
                    'w' => output.push_str(r"[^\p{P}\p{Z}\p{C}]"),
                    'W' => output.push_str(r"[\p{P}\p{Z}\p{C}]"),
                    'p' | 'P' => {
                        let mut name = String::new();

                        if characters.peek() == Some(&'{') {
                            for next in characters.by_ref() {
                                name.push(next);
                                if next == '}' {
                                    break;
                                }
                            }
                        }

                        if name.starts_with("{Is") {
                            return Err(TextPatternError::UnsupportedBlock {
                                pattern: pattern.to_owned(),
                                escape: format!("\\{escaped}{name}"),
                            });
                        }

                        output.push('\\');
                        output.push(escaped);
                        output.push_str(&name);
                    }
                    other => {
                        output.push('\\');
                        output.push(other);
                    }
                }
            }
            '[' if !in_class => {
                class_depth = 1;
                output.push('[');
            }
            '-' if in_class && characters.peek() == Some(&'[') => {
                characters.next();
                class_depth += 1;
                output.push_str("--[");
            }
            '[' | '&' | '~' if in_class => {
                output.push('\\');
                output.push(character);
            }
            ']' if in_class => {
                class_depth -= 1;
                output.push(']');

                // The subtracted class closes the class it belongs to.
                if class_depth == 1 && characters.peek() == Some(&']') {
                    characters.next();
                    class_depth = 0;
                    output.push(']');
                }
            }
            '.' if !in_class => output.push_str(r"[^\n\r]"),
            '^' | '$' if !in_class => {
                output.push('\\');
                output.push(character);
            }
            other => output.push(other),
        }
    }

    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pattern(source: &str) -> TextPattern {
        TextPattern::new(source).unwrap_or_else(|error| panic!("{error}"))
    }

    #[test]
    fn a_pattern_matches_the_whole_value() {
        let digits = pattern("[0-9]{4}");

        assert!(digits.matches("2026"));
        assert!(!digits.matches("x2026"));
        assert!(!digits.matches("20261"));

        let either = pattern("on|off");
        assert!(either.matches("off"));
        assert!(!either.matches("onoff"));
    }

    #[test]
    fn caret_and_dollar_are_characters_outside_a_class() {
        let price = pattern(r"\$[0-9]+\^2");

        assert!(price.matches("$12^2"));
        assert!(pattern("a$").matches("a$"));
        assert!(pattern("[^a]").matches("b"));
        assert!(!pattern("[^a]").matches("a"));
    }

    #[test]
    fn whitespace_dot_and_word_take_their_xml_schema_meaning() {
        assert!(pattern(r"a\sb").matches("a\tb"));
        assert!(!pattern(r"a\sb").matches("a\u{A0}b"));
        assert!(!pattern("a.b").matches("a\rb"));
        assert!(pattern(r"\w+").matches("Wohnzimmer2"));
        assert!(!pattern(r"\w").matches("."));
        assert!(!pattern(r"\w").matches(" "));
    }

    #[test]
    fn name_characters_follow_the_xml_productions() {
        let name = pattern(r"\i\c*");

        assert!(name.matches("_living-room.2"));
        assert!(name.matches("Küche"));
        assert!(!name.matches("2nd"));
        assert!(!name.matches("-dash"));
        assert!(pattern(r"[\i\d]+").matches("a1b2"));
    }

    #[test]
    fn class_subtraction_and_literal_set_operators_translate() {
        let consonants = pattern("[a-z-[aeiou]]+");

        assert!(consonants.matches("rhythm"));
        assert!(!consonants.matches("rain"));
        assert!(pattern("[a&&b]+").matches("a&b"));
        assert!(pattern("[~]").matches("~"));
    }

    #[test]
    fn a_block_escape_is_refused_as_unsupported() {
        assert!(matches!(
            TextPattern::new(r"\p{IsBasicLatin}+"),
            Err(TextPatternError::UnsupportedBlock { escape, .. }) if escape == r"\p{IsBasicLatin}"
        ));
        assert!(pattern(r"\p{Lu}\p{Ll}*").matches("Flur"));
    }
}
