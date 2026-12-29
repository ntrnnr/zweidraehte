//! Conditions on telegrams, such as a user types them to find some.
//!
//! ```text
//! any   = all { ("or" | "||") all }
//! all   = one { ["and" | "&&"] one }
//! one   = { "not" | "!" } ( "(" any ")" | field operator value | field | word )
//! operator = "==" | "=" | "!=" | "<" | "<=" | ">" | ">=" | "~"
//! ```
//!
//! Words beside each other all have to be there, so what somebody types without
//! knowing any of this does what it looks like.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::fmt;

use zweidraehte_proto::address::{GroupAddress, IndividualAddress};

use crate::field::{Destination, Dissection, Field, FieldKey, FieldValue, Value};

/// How deep parentheses may be nested, as each level takes some of the stack.
const MAX_DEPTH: usize = 32;

/// A condition on a telegram.
///
/// - `ldata.source == 1.1.5` compares a field by its [`FieldKey`]. The names
///   `source`, `destination`, `service` and `value` stand for what the
///   [`Summary`](crate::Summary) has.
/// - `==` and `!=` take a number, the name of a number, an address, octets or
///   a text. Upper and lower case are the same. `<` and its like compare
///   numbers, also that of a value with a unit, and addresses. `~` looks for a
///   part of a text or for some of the octets.
/// - `secure.apdu` alone asks whether there is such a field.
/// - Anything else is a word, for the caller to look for.
///
/// If a telegram has several fields of the kind, one that fits is enough. `!=`
/// wants at least one, and that none is equal; `not` also takes telegrams
/// without any.
///
/// A key or password is never compared: it is hidden, and an answer would tell
/// something about it.
///
/// ```
/// use zweidraehte_dissect::{Expression, Medium, dissect_cemi};
///
/// let frame = [0x29, 0x00, 0xBC, 0xE0, 0x11, 0x05, 0x0A, 0x03, 0x01, 0x00, 0x81];
/// let dissection = dissect_cemi(&frame, Medium::Tp1);
///
/// let expression: Expression = "source == 1.1.5 and not ldata.hop_count < 6".parse()?;
/// assert!(expression.is_met(Some(&dissection), &|_word| false));
/// # Ok::<(), zweidraehte_dissect::ExpressionError>(())
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct Expression(Node);

#[derive(Debug, Clone, PartialEq)]
enum Node {
    All(Vec<Node>),
    Any(Vec<Node>),
    Not(Box<Node>),
    /// In small letters.
    Word(String),
    Present(FieldKey),
    Compare(Subject, Operator, Literal),
}

/// What an [`Expression`] compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Subject {
    Field(FieldKey),
    Source,
    Destination,
    Service,
    Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operator {
    Equal,
    NotEqual,
    Less,
    LessOrEqual,
    Greater,
    GreaterOrEqual,
    Contains,
}

/// Why a text is no [`Expression`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExpressionError {
    /// Where in the text, in octets.
    pub at: usize,
    pub kind: ExpressionErrorKind,
}

/// The kinds of [`ExpressionError`]. They are typed so that a front end can
/// translate them; their `Display` is English.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExpressionErrorKind {
    /// No field is called that.
    UnknownField(String),
    /// Nothing follows an operator, or there is nothing at all.
    Incomplete,
    /// An operator, a parenthesis or `or` is where a condition should be.
    Misplaced(String),
    /// A quotation mark or a parenthesis has no other one.
    Unpaired(char),
    TooDeep,
}

impl fmt::Display for ExpressionErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownField(name) => write!(f, "There is no field {name}"),
            Self::Incomplete => f.write_str("Something is missing at the end"),
            Self::Misplaced(token) => write!(f, "{token} is not possible here"),
            Self::Unpaired(mark) => write!(f, "A {mark} has no counterpart"),
            Self::TooDeep => f.write_str("There are too many parentheses in each other"),
        }
    }
}

impl fmt::Display for ExpressionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.kind.fmt(f)
    }
}

impl std::error::Error for ExpressionError {}

// ================================================================================
// Reading an expression
// ================================================================================

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Token<'a> {
    Open,
    Close,
    And,
    Or,
    Not,
    Operator(Operator),
    Word(&'a str),
    /// Was in quotation marks, and is no name of a field.
    Quoted(&'a str),
}

struct Parser<'a> {
    text: &'a str,
    /// Each with where it starts and ends.
    tokens: Vec<(usize, usize, Token<'a>)>,
    next: usize,
    depth: usize,
}

const SYMBOLS: [(&str, Token<'static>); 13] = [
    ("&&", Token::And),
    ("||", Token::Or),
    ("==", Token::Operator(Operator::Equal)),
    ("!=", Token::Operator(Operator::NotEqual)),
    ("<=", Token::Operator(Operator::LessOrEqual)),
    (">=", Token::Operator(Operator::GreaterOrEqual)),
    ("=", Token::Operator(Operator::Equal)),
    ("<", Token::Operator(Operator::Less)),
    (">", Token::Operator(Operator::Greater)),
    ("~", Token::Operator(Operator::Contains)),
    ("!", Token::Not),
    ("(", Token::Open),
    (")", Token::Close),
];

pub(crate) fn tokens(text: &str) -> Result<Vec<(usize, usize, Token<'_>)>, ExpressionError> {
    let symbol_at = |at: usize| SYMBOLS.iter().find(|(symbol, _)| text[at..].starts_with(symbol));
    let mut tokens = Vec::new();
    let mut at = 0;

    while let Some(first) = text[at..].chars().next() {
        if first.is_whitespace() {
            at += first.len_utf8();
            continue;
        }

        let (end, token) = if first == '"' {
            let start = at + 1;
            let Some(len) = text[start..].find('"') else {
                return Err(ExpressionError { at, kind: ExpressionErrorKind::Unpaired('"') });
            };

            (start + len + 1, Token::Quoted(&text[start..start + len]))
        } else if let Some((symbol, token)) = symbol_at(at) {
            (at + symbol.len(), token.clone())
        } else {
            let ends = |(offset, letter): &(usize, char)| {
                letter.is_whitespace() || *letter == '"' || symbol_at(at + offset).is_some()
            };
            let end = text[at..].char_indices().find(ends).map_or(text.len(), |(offset, _)| at + offset);
            let word = &text[at..end];
            let token = match word.to_ascii_lowercase().as_str() {
                "and" => Token::And,
                "or" => Token::Or,
                "not" => Token::Not,
                _ => Token::Word(word),
            };

            (end, token)
        };
        tokens.push((at, end, token));
        at = end;
    }

    Ok(tokens)
}

impl std::str::FromStr for Expression {
    type Err = ExpressionError;

    fn from_str(text: &str) -> Result<Self, ExpressionError> {
        let mut parser = Parser { text, tokens: tokens(text)?, next: 0, depth: 0 };
        let node = parser.any()?;

        // Only a parenthesis ends an expression before the text does.
        match parser.tokens.get(parser.next) {
            Some(_) => Err(parser.error(ExpressionErrorKind::Unpaired(')'))),
            None => Ok(Self(node)),
        }
    }
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&Token<'a>> {
        self.tokens.get(self.next).map(|(_, _, token)| token)
    }

    /// Go on if `token` comes next.
    fn take(&mut self, token: &Token<'_>) -> bool {
        let is_next = self.peek() == Some(token);
        self.next += usize::from(is_next);

        is_next
    }

    /// An error at the next token.
    fn error(&self, kind: ExpressionErrorKind) -> ExpressionError {
        ExpressionError { at: self.tokens.get(self.next).map_or(self.text.len(), |(start, ..)| *start), kind }
    }

    fn any(&mut self) -> Result<Node, ExpressionError> {
        let mut nodes = vec![self.all()?];
        while self.take(&Token::Or) {
            nodes.push(self.all()?);
        }

        Ok(if nodes.len() == 1 { nodes.remove(0) } else { Node::Any(nodes) })
    }

    fn all(&mut self) -> Result<Node, ExpressionError> {
        let mut nodes = vec![self.one()?];
        loop {
            let is_and = self.take(&Token::And);
            if !is_and && matches!(self.peek(), None | Some(Token::Or | Token::Close)) {
                break;
            }
            nodes.push(self.one()?);
        }

        Ok(if nodes.len() == 1 { nodes.remove(0) } else { Node::All(nodes) })
    }

    fn one(&mut self) -> Result<Node, ExpressionError> {
        // Two of them are none.
        let mut is_negated = false;
        while self.take(&Token::Not) {
            is_negated = !is_negated;
        }

        let Some((start, end, token)) = self.tokens.get(self.next).cloned() else {
            return Err(self.error(ExpressionErrorKind::Incomplete));
        };
        let node = match token {
            Token::Open => {
                if self.depth == MAX_DEPTH {
                    return Err(self.error(ExpressionErrorKind::TooDeep));
                }
                self.next += 1;
                self.depth += 1;
                let node = self.any()?;
                self.depth -= 1;
                if !self.take(&Token::Close) {
                    return Err(ExpressionError { at: start, kind: ExpressionErrorKind::Unpaired('(') });
                }

                node
            }
            Token::Word(word) => {
                self.next += 1;
                self.named(word, start)?
            }
            Token::Quoted(word) => {
                self.next += 1;
                Node::Word(word.to_lowercase())
            }
            _ => return Err(self.error(ExpressionErrorKind::Misplaced(self.text[start..end].to_owned()))),
        };

        Ok(if is_negated { Node::Not(Box::new(node)) } else { node })
    }

    /// What starts with a word, which was at `at`.
    fn named(&mut self, word: &str, at: usize) -> Result<Node, ExpressionError> {
        let Some(&Token::Operator(operator)) = self.peek() else {
            // Some fields have the name of an ordinary word, such as `load`.
            let field = FieldKey::find(word).filter(|_| word.contains('.'));

            return Ok(field.map_or_else(|| Node::Word(word.to_lowercase()), Node::Present));
        };

        let unknown = || ExpressionError { at, kind: ExpressionErrorKind::UnknownField(word.to_owned()) };
        let subject = Subject::find(word).ok_or_else(unknown)?;

        self.next += 1;
        let value = match self.tokens.get(self.next) {
            Some((_, _, Token::Word(value) | Token::Quoted(value))) => *value,
            // They are only words here.
            Some((start, end, Token::And | Token::Or | Token::Not)) => &self.text[*start..*end],
            Some((start, end, _)) => {
                return Err(self.error(ExpressionErrorKind::Misplaced(self.text[*start..*end].to_owned())));
            }
            None => return Err(self.error(ExpressionErrorKind::Incomplete)),
        };
        self.next += 1;

        Ok(Node::Compare(subject, operator, Literal::new(value)))
    }
}

// ================================================================================
// Looking at a telegram
// ================================================================================

impl Expression {
    /// Whether it is met by a telegram, or by something else that a list has
    /// words for: that has no `dissection`.
    ///
    /// `has_word` tells whether a word, which is in small letters, is there.
    pub fn is_met(&self, dissection: Option<&Dissection>, has_word: &dyn Fn(&str) -> bool) -> bool {
        self.0.is_met(dissection, has_word)
    }

    /// Whether it is one of several that is enough. It takes parentheses to
    /// add a condition to it.
    pub fn is_alternative(&self) -> bool {
        matches!(self.0, Node::Any(_))
    }
}

impl Node {
    fn is_met(&self, dissection: Option<&Dissection>, has_word: &dyn Fn(&str) -> bool) -> bool {
        match self {
            Self::All(nodes) => nodes.iter().all(|node| node.is_met(dissection, has_word)),
            Self::Any(nodes) => nodes.iter().any(|node| node.is_met(dissection, has_word)),
            Self::Not(node) => !node.is_met(dissection, has_word),
            Self::Word(word) => has_word(word),
            Self::Present(key) => {
                dissection.is_some_and(|dissection| dissection.fields().any(|field| field.key == *key))
            }
            Self::Compare(subject, operator, literal) => {
                dissection.is_some_and(|dissection| subject.is_met(dissection, *operator, literal))
            }
        }
    }
}

impl Dissection {
    /// All fields, each before those that it consists of.
    pub fn fields(&self) -> impl Iterator<Item = &Field> {
        self.layers.iter().flat_map(Field::descendants)
    }
}

impl Subject {
    /// The names that stand for what the summary has.
    pub(crate) const OF_SUMMARY: [(&str, Self); 4] = [
        ("destination", Self::Destination),
        ("service", Self::Service),
        ("source", Self::Source),
        ("value", Self::Value),
    ];

    /// What is called `name` in an expression.
    pub fn find(name: &str) -> Option<Self> {
        let of_summary = Self::OF_SUMMARY.iter().find(|(known, _)| known.eq_ignore_ascii_case(name));

        of_summary.map(|(_, subject)| *subject).or_else(|| FieldKey::find(name).map(Self::Field))
    }

    /// The values of a telegram that can be compared, as they are written in an
    /// expression.
    pub fn literals(self, dissection: &Dissection) -> Vec<String> {
        self.values(dissection).iter().filter_map(|value| literal_of(value)).collect()
    }

    fn values(self, dissection: &Dissection) -> Vec<Cow<'_, FieldValue>> {
        let summary = &dissection.summary;
        let value = match self {
            Self::Field(key) => {
                let fields = dissection.fields();
                let fields =
                    fields.filter(|field| field.key == key && !field.is_secret && field.value != FieldValue::None);

                return fields.map(|field| Cow::Borrowed(&field.value)).collect();
            }
            Self::Source => summary.source.map(FieldValue::Individual),
            Self::Destination => match summary.destination {
                Some(Destination::Individual(address)) => Some(FieldValue::Individual(address)),
                Some(Destination::Group(address)) => Some(FieldValue::Group(address)),
                Some(Destination::PollGroup(group)) => Some(FieldValue::Number(group.into())),
                Some(Destination::Zone(zone)) => Some(FieldValue::Hex(zone.into())),
                Some(Destination::Broadcast) => Some(FieldValue::Text("broadcast".into())),
                Some(Destination::SystemBroadcast) => Some(FieldValue::Text("system broadcast".into())),
                None => None,
            },
            Self::Service => Some(FieldValue::Text(summary.service.clone())),
            Self::Value => match (&summary.value_text, &summary.value) {
                (Some(text), _) => Some(FieldValue::Text(text.clone().into())),
                (None, Some(Value::Short(value))) => Some(FieldValue::Hex((*value).into())),
                (None, Some(Value::Octets(octets))) => Some(FieldValue::Octets(octets.clone())),
                (None, None) => None,
            },
        };

        value.map(Cow::Owned).into_iter().collect()
    }

    fn is_met(self, dissection: &Dissection, operator: Operator, literal: &Literal) -> bool {
        let values = self.values(dissection);

        match operator {
            Operator::NotEqual => !values.is_empty() && values.iter().all(|value| literal.fits(value, operator)),
            _ => values.iter().any(|value| literal.fits(value, operator)),
        }
    }
}

/// What something is compared with, read in every way that it can be. Which one
/// counts depends on the field.
#[derive(Debug, Clone, PartialEq)]
struct Literal {
    /// In small letters.
    text: String,
    number: Option<u64>,
    decimal: Option<f64>,
    individual: Option<IndividualAddress>,
    group: Option<GroupAddress>,
    octets: Option<Vec<u8>>,
}

impl Literal {
    fn new(text: &str) -> Self {
        let number = match text.strip_prefix("0x").or(text.strip_prefix("0X")) {
            Some(digits) => u64::from_str_radix(digits, 16).ok(),
            None => text.parse().ok(),
        };

        Self {
            text: text.to_lowercase(),
            number,
            decimal: decimal(text).or(number.map(|number| number as f64)),
            individual: text.parse().ok(),
            group: text.parse().ok(),
            octets: octets(text),
        }
    }

    fn fits(&self, value: &FieldValue, operator: Operator) -> bool {
        match operator {
            Operator::Equal => self.is_equal(value),
            Operator::NotEqual => !self.is_equal(value),
            Operator::Less => self.order(value).is_some_and(Ordering::is_lt),
            Operator::LessOrEqual => self.order(value).is_some_and(Ordering::is_le),
            Operator::Greater => self.order(value).is_some_and(Ordering::is_gt),
            Operator::GreaterOrEqual => self.order(value).is_some_and(Ordering::is_ge),
            Operator::Contains => self.is_in(value),
        }
    }

    fn is_equal(&self, value: &FieldValue) -> bool {
        match value {
            FieldValue::Named { name, .. } | FieldValue::NamedHex { name, .. } if name.to_lowercase() == self.text => {
                true
            }
            FieldValue::Text(text) if text.to_lowercase() == self.text => true,
            FieldValue::Octets(octets) => self.octets.as_ref() == Some(octets),
            _ => self.order(value) == Some(Ordering::Equal),
        }
    }

    /// How `value` is ordered against this, if both are of a kind.
    fn order(&self, value: &FieldValue) -> Option<Ordering> {
        match value {
            FieldValue::Number(value)
            | FieldValue::Hex(value)
            | FieldValue::Named { code: value, .. }
            | FieldValue::NamedHex { code: value, .. } => Some(value.cmp(&self.number?)),
            FieldValue::Individual(address) => Some(address.cmp(&self.individual?)),
            FieldValue::Group(address) => Some(address.cmp(&self.group?)),
            // Such as `21.5 °C`.
            FieldValue::Text(text) => decimal(text.split_whitespace().next()?)?.partial_cmp(&self.decimal?),
            FieldValue::None | FieldValue::Octets(_) => None,
        }
    }

    fn is_in(&self, value: &FieldValue) -> bool {
        let text: Cow<'_, str> = match value {
            FieldValue::None => return false,
            // A digit of one and a digit of the next are nothing.
            FieldValue::Octets(octets) => {
                let Some(wanted) = &self.octets else { return false };

                return octets.windows(wanted.len()).any(|window| window == wanted);
            }
            FieldValue::Number(number) => number.to_string().into(),
            FieldValue::Hex(number) => format!("0x{number:x}").into(),
            FieldValue::Named { name, .. } | FieldValue::NamedHex { name, .. } => Cow::Borrowed(name),
            FieldValue::Individual(address) => address.to_string().into(),
            FieldValue::Group(address) => address.to_string().into(),
            FieldValue::Text(text) => Cow::Borrowed(text),
        };

        text.to_lowercase().contains(&self.text)
    }
}

/// A number with or without a fraction. `parse` alone also takes `inf` and
/// `nan`, which are words here.
fn decimal(text: &str) -> Option<f64> {
    text.ends_with(|last: char| last.is_ascii_digit()).then(|| text.parse().ok()).flatten()
}

/// Octets of two hexadecimal digits each, with or without spaces.
fn octets(text: &str) -> Option<Vec<u8>> {
    let digits = text.chars().filter(|digit| !digit.is_whitespace());
    let digits = digits.map(|digit| digit.to_digit(16)).collect::<Option<Vec<_>>>()?;
    let (pairs, rest) = digits.as_chunks::<2>();

    (rest.is_empty() && !pairs.is_empty()).then(|| pairs.iter().map(|[high, low]| (high << 4 | low) as u8).collect())
}

// ================================================================================
// Writing an expression
// ================================================================================

impl Field {
    /// An [`Expression`] for the telegrams in which this field has the same
    /// value. `None` for a secret, and for one that cannot be told apart by an
    /// expression.
    pub fn to_expression(&self) -> Option<String> {
        match &self.value {
            _ if self.is_secret => None,
            FieldValue::None => self.key.as_str().contains('.').then(|| self.key.to_string()),
            value => Some(format!("{} == {}", self.key, literal_of(value)?)),
        }
    }
}

/// `value` as it is written in an expression.
fn literal_of(value: &FieldValue) -> Option<String> {
    let quoted = |text: &str| (!text.contains('"')).then(|| format!("\"{text}\""));

    match value {
        FieldValue::None => None,
        FieldValue::Number(number) => Some(number.to_string()),
        FieldValue::Hex(number) => Some(format!("0x{number:X}")),
        FieldValue::Named { name, .. } | FieldValue::NamedHex { name, .. } => quoted(name),
        FieldValue::Individual(address) => Some(address.to_string()),
        FieldValue::Group(address) => Some(address.to_string()),
        FieldValue::Octets(octets) => {
            quoted(&octets.iter().map(|octet| format!("{octet:02X}")).collect::<Vec<_>>().join(" "))
        }
        FieldValue::Text(text) => quoted(text),
    }
}

#[cfg(test)]
mod tests {
    use quickcheck_macros::quickcheck;

    use super::*;
    use crate::values::{DecodedValue, Undecoded, ValuePart, Values};
    use crate::{Dissector, Medium, dissect_cemi};

    /// 1.1.5 switches 1/2/3 on.
    const SWITCH: [u8; 11] = [0x29, 0x00, 0xBC, 0xE0, 0x11, 0x05, 0x0A, 0x03, 0x01, 0x00, 0x81];
    /// 1.1.5 asks 1.1.100 for property 11 of object 0.
    const READ: [u8; 15] = [0x29, 0x00, 0xB0, 0x60, 0x11, 0x05, 0x11, 0x64, 0x05, 0x03, 0xD5, 0x00, 0x0B, 0x10, 0x01];
    const WRITE: [u8; 13] = [0x29, 0x00, 0xBC, 0xE0, 0x11, 0x05, 0x0A, 0x04, 0x03, 0x00, 0x80, 0x0C, 0x33];

    /// A temperature for every group address.
    struct Temperature;

    impl Values for Temperature {
        fn decode(&self, _group: GroupAddress, _value: &Value) -> Result<DecodedValue, Undecoded> {
            let part = ValuePart { name: String::new(), text: "-5.5 °C".into(), width: 16, is_reserved: false };

            Ok(DecodedValue { data_type: "9.001".into(), text: part.text.clone(), parts: vec![part] })
        }
    }

    fn is_met(expression: &str, frame: &[u8]) -> bool {
        let expression: Expression = expression.parse().unwrap_or_else(|error| panic!("{expression}: {error}"));
        let dissection = dissect_cemi(frame, Medium::Tp1);

        expression.is_met(Some(&dissection), &|word| dissection.summary.service.to_lowercase().contains(word))
    }

    #[test]
    fn values_are_compared_as_what_the_field_is() {
        for met in [
            "ldata.source == 1.1.5",
            "LData.Source = 1.1.5",
            "source >= 1.1.0 source <= 1.1.255",
            "source ~ 1.1.",
            "source != 1.1.50",
            "destination == 1/2/3",
            "destination ~ 1/2/",
            "service == a_groupvalue_write",
            "value == 1",
            "ldata.hop_count == 0x6",
            "ldata.hop_count > 5",
            "cemi.code == l_data.ind",
            "cemi.code == 0x29",
            "ldata.priority ~ LO",
            "ldata.source",
        ] {
            assert!(is_met(met, &SWITCH), "{met}");
        }
        for unmet in [
            "source == 1.1.50",
            "source == 1/2/3",
            "source > 1.1.5",
            "destination == 1.1.5",
            "ldata.hop_count < 6",
            "ldata.hop_count < low",
            "property.id",
            // There is none that could be another.
            "property.id != 5",
        ] {
            assert!(!is_met(unmet, &SWITCH), "{unmet}");
        }

        assert!(is_met("property.id == 11 and property.object_index == 0", &READ));
        assert!(is_met("value == 0C33 value == \"0c 33\" value ~ 33", &WRITE));
        assert!(!is_met("value ~ C3", &WRITE), "these are halves of two octets");
    }

    #[test]
    fn a_value_with_a_unit_is_a_number() {
        let dissection = Dissector::default().with_values(&Temperature).dissect_cemi(&WRITE, Medium::Tp1);
        let is_met = |text: &str| text.parse::<Expression>().expect("it is one").is_met(Some(&dissection), &|_| false);

        assert!(is_met("value < 0 value > -6 value == -5.50 group.value ~ °c and group.data_type == 9.001"));
        assert!(!is_met("value > -5 or value == 5.5 or value < nan"));
    }

    #[test]
    fn conditions_are_combined() {
        for met in [
            "write",
            "groupvalue WRITE",
            "\"Value_Write\"",
            "read or write",
            "read and nothing or write",
            "write && (read || value == 1)",
            "not read",
            "!read !(memory or nothing)",
            "not not write",
            "not property.id == 11",
        ] {
            assert!(is_met(met, &SWITCH), "{met}");
        }
        for unmet in ["write read", "write and (read or memory)", "not (write or read)", "not write or read"] {
            assert!(!is_met(unmet, &SWITCH), "{unmet}");
        }
    }

    /// An entry that is no telegram has only words.
    #[test]
    fn without_a_telegram_there_are_no_fields() {
        let is_met =
            |text: &str| text.parse::<Expression>().expect("it is one").is_met(None, &|word| "lost".contains(word));

        assert!(is_met("lost") && is_met("not source == 1.1.5"));
        assert!(!is_met("source != 1.1.5") && !is_met("ldata.source"));
    }

    #[test]
    fn errors_say_what_and_where() {
        use ExpressionErrorKind::*;

        for (text, at, kind) in [
            ("", 0, Incomplete),
            ("a and ldata.sorce == 1", 6, UnknownField("ldata.sorce".into())),
            ("ldata.source ==", 15, Incomplete),
            ("ldata.source == )", 16, Misplaced(")".into())),
            ("a or", 4, Incomplete),
            ("or a", 0, Misplaced("or".into())),
            ("== 5", 0, Misplaced("==".into())),
            ("a (b", 2, Unpaired('(')),
            ("a) b", 1, Unpaired(')')),
            ("a \"b", 2, Unpaired('"')),
        ] {
            assert_eq!(text.parse::<Expression>(), Err(ExpressionError { at, kind }), "{text}");
        }
        assert_eq!("(".repeat(100_000).parse::<Expression>().expect_err("it is too deep").kind, TooDeep);
    }

    #[test]
    fn a_secret_is_not_compared() {
        let mut dissection = dissect_cemi(&SWITCH, Medium::Tp1);
        fn hide(fields: &mut [Field]) {
            for field in fields {
                field.is_secret = true;
                hide(&mut field.children);
            }
        }
        hide(&mut dissection.layers);

        for text in ["ldata.hop_count == 6", "ldata.hop_count != 5", "ldata.hop_count < 7"] {
            assert!(!text.parse::<Expression>().expect("it is one").is_met(Some(&dissection), &|_| false), "{text}");
        }
        assert!(dissection.fields().all(|field| field.to_expression().is_none()));
    }

    #[quickcheck]
    fn no_text_panics(text: String) {
        let _ = text.parse::<Expression>();
    }

    /// Texts of the pieces that there are have more in them than any others.
    #[quickcheck]
    fn no_combination_panics(choices: Vec<u8>) {
        let pieces =
            ["(", ")", "not", "and", "or", "==", "~", "\"", "ldata.source", "1.1.5", "wörd", " ", "&", "|", "!"];
        let text: String = choices.iter().map(|choice| pieces[usize::from(*choice) % pieces.len()]).collect();

        if let Ok(expression) = text.parse::<Expression>() {
            expression.is_met(Some(&dissect_cemi(&SWITCH, Medium::Tp1)), &|_| true);
        }
    }

    #[quickcheck]
    fn every_field_finds_its_own_telegram(frame: Vec<u8>) -> bool {
        [&SWITCH[..], &READ, &WRITE, &frame].iter().all(|frame| {
            let dissection = dissect_cemi(frame, Medium::Tp1);

            dissection.fields().filter_map(Field::to_expression).all(|text| {
                let expression: Expression = text.parse().unwrap_or_else(|error| panic!("{text}: {error}"));
                expression.is_met(Some(&dissection), &|_| false)
            })
        })
    }
}
