//! What can come next in an [`Expression`](crate::Expression) that somebody is
//! typing.

use std::ops::Range;

use crate::expression::{Subject, Token, tokens};
use crate::field::FieldKey;

const OPERATORS: [&str; 7] = ["==", "!=", "~", "<", "<=", ">", ">="];

/// What the text cursor is at, for a front end to suggest something.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Completion {
    /// What a suggestion replaces, in octets. It is empty where nothing was
    /// typed yet.
    pub range: Range<usize>,
    /// What was typed of it, without a quotation mark.
    pub typed: String,
    pub wanted: Wanted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Wanted {
    /// The name of a field, unless it becomes a word.
    Field,
    Operator,
    /// A value, for example one of [`Subject::literals`].
    Value(Subject),
}

/// Find out what can be completed at `cursor`, an offset in `text` in octets.
///
/// `None` where there is nothing to say: in the middle of a word, or before
/// anything was typed that could be the name of a field.
///
/// ```
/// use zweidraehte_dissect::complete;
///
/// let completion = complete("write and hop", 13).expect("a field may be meant");
/// assert_eq!(completion.range, 10..13);
/// assert_eq!(completion.fields().collect::<Vec<_>>(), ["ldata.hop_count"]);
/// ```
pub fn complete(text: &str, cursor: usize) -> Option<Completion> {
    let before = text.get(..cursor)?;
    if text[cursor..].starts_with(|next: char| !next.is_whitespace() && next != ')') {
        return None;
    }

    // A value in quotation marks has no second one yet.
    let (mut before, open) = match tokens(before) {
        Ok(tokens) => (tokens, None),
        Err(error) => (tokens(&before[..error.at]).ok()?, Some(error.at)),
    };

    let (start, typed) = match (open, before.last()) {
        (Some(start), _) => (start, &text[start + 1..cursor]),
        (None, Some(&(start, end, Token::Word(word)))) if end == cursor => {
            before.pop();
            (start, word)
        }
        // It is complete.
        (None, Some(&(_, end, Token::Quoted(_)))) if end == cursor => return None,
        _ => (cursor, ""),
    };

    let wanted = match &before[..] {
        [.., (_, _, Token::Word(name)), (_, _, Token::Operator(_))] => Wanted::Value(Subject::find(name)?),
        // The value of another field may be called like one.
        [.., (_, _, Token::Operator(_)), (_, _, Token::Word(_))] if start == cursor => return None,
        [.., (_, _, Token::Word(name))] if start == cursor && open.is_none() => {
            Subject::find(name)?;
            Wanted::Operator
        }
        // About every field has any single letter in it.
        _ if open.is_none() && typed.chars().count() >= 2 => Wanted::Field,
        _ => return None,
    };

    Some(Completion { range: start..cursor, typed: typed.to_owned(), wanted })
}

impl Completion {
    /// The names of fields that have a part which starts with what was typed.
    /// Those that start with it as a whole come first.
    pub fn fields(&self) -> impl Iterator<Item = &'static str> {
        let typed = self.typed.to_ascii_lowercase();
        let names = Subject::OF_SUMMARY.iter().map(|(name, _)| *name).chain(FieldKey::all().map(FieldKey::as_str));
        let (first, others): (Vec<_>, Vec<_>) = names
            .filter(|name| {
                let mut starts =
                    name.char_indices().filter(|(at, _)| *at == 0 || !name.as_bytes()[at - 1].is_ascii_alphanumeric());

                starts.any(|(at, _)| name[at..].starts_with(&typed))
            })
            .partition(|name| name.starts_with(&typed));

        first.into_iter().chain(others)
    }

    pub fn operators(&self) -> impl Iterator<Item = &'static str> {
        OPERATORS.into_iter()
    }
}

#[cfg(test)]
mod tests {
    use quickcheck_macros::quickcheck;

    use super::*;

    /// What is wanted at the end of `text`, and where it starts.
    fn at_end(text: &str) -> Option<(usize, String, Wanted)> {
        complete(text, text.len()).map(|completion| (completion.range.start, completion.typed, completion.wanted))
    }

    #[test]
    fn every_part_of_a_comparison_is_completed() {
        let hop_count = Subject::find("ldata.hop_count").expect("it is a field");

        for (text, start, typed, wanted) in [
            ("ho", 0, "ho", Wanted::Field),
            ("write (not LDATA.ho", 11, "LDATA.ho", Wanted::Field),
            ("source ", 7, "", Wanted::Operator),
            ("source==", 8, "", Wanted::Value(Subject::Source)),
            ("a or source == 1.1", 15, "1.1", Wanted::Value(Subject::Source)),
            ("service == \"A_Gr", 11, "A_Gr", Wanted::Value(Subject::Service)),
            ("ldata.hop_count < ", 18, "", Wanted::Value(hop_count)),
        ] {
            assert_eq!(at_end(text), Some((start, typed.to_owned(), wanted)), "{text}");
        }
        for text in ["", "s", "write ", "nothing == ", "service == source ", "service == \"A\"", "a \"so", "a and "] {
            assert_eq!(at_end(text), None, "{text}");
        }

        assert_eq!(complete("source == 1", 3), None, "it is in the middle of a word");
        assert_eq!(complete("(sou)", 4).map(|completion| completion.range), Some(1..4));
    }

    #[test]
    fn a_field_is_found_by_any_of_its_parts() {
        let fields =
            |typed: &str| complete(typed, typed.len()).expect("a field may be meant").fields().collect::<Vec<_>>();

        assert_eq!(fields("source"), ["source", "ldata.source", "poll.source"]);
        assert_eq!(fields("count"), [
            "adc.count",
            "ldata.hop_count",
            "load.object_count",
            "memory.count",
            "property.count"
        ]);
        assert!(fields("write").iter().all(|name| name.contains("write")));
        assert!(fields("kitchen").is_empty());
    }

    #[quickcheck]
    fn no_text_panics(text: String) {
        for cursor in 0..=text.len() + 1 {
            if let Some(completion) = complete(&text, cursor) {
                assert!(text.get(completion.range.clone()).is_some());
                completion.fields().count();
            }
        }
    }
}
