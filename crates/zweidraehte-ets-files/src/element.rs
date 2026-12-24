//! An XML document as a tree of elements.
//!
//! The [`schema`](crate::schema) has types for the documents that this crate
//! works with. A tree is for those that have to be kept as they are, with
//! what the schema types do not know: it is read, changed in places and
//! written again.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

/// Why a document could not be read as a tree.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DocumentError {
    #[error("the document is not valid XML: {0}")]
    Xml(#[from] quick_xml::Error),
    #[error("the document is not valid XML: {0}")]
    Attribute(#[from] quick_xml::events::attributes::AttrError),
    #[error("the document ends too early")]
    Incomplete,
}

/// An element, which loses what is read of it. What is left in the end was
/// not read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Element {
    pub(crate) name: String,
    pub(crate) attributes: BTreeMap<String, String>,
    pub(crate) children: Vec<Element>,
    /// What is written between its tags. Only the data of plug-ins has any.
    pub(crate) text: String,
}

impl Element {
    pub(crate) fn parse(source: &str) -> Result<Self, DocumentError> {
        let mut reader = Reader::from_str(source.trim_start_matches('\u{feff}'));
        // The document itself is the parent of its root.
        let mut open = vec![Self::default()];

        loop {
            match reader.read_event()? {
                Event::Start(start) => open.push(Self::new(&start)?),
                Event::Empty(start) => {
                    let element = Self::new(&start)?;
                    open.last_mut().ok_or(DocumentError::Incomplete)?.children.push(element);
                }
                Event::End(_) => {
                    let element = open.pop().ok_or(DocumentError::Incomplete)?;
                    open.last_mut().ok_or(DocumentError::Incomplete)?.children.push(element);
                }
                Event::Text(text) => {
                    let element = open.last_mut().ok_or(DocumentError::Incomplete)?;
                    element.text.push_str(text.unescape()?.trim());
                }
                Event::Eof => break,
                _ => {}
            }
        }

        match (open.pop(), open.is_empty()) {
            (Some(document), true) => Ok(document),
            _ => Err(DocumentError::Incomplete),
        }
    }

    fn new(start: &BytesStart<'_>) -> Result<Self, DocumentError> {
        let name = String::from_utf8_lossy(start.local_name().as_ref()).into_owned();
        let mut attributes = BTreeMap::new();

        for attribute in start.attributes() {
            let attribute = attribute?;
            let key = String::from_utf8_lossy(attribute.key.as_ref()).into_owned();
            attributes.insert(key, attribute.unescape_value()?.into_owned());
        }

        Ok(Self { name, attributes, ..Self::default() })
    }

    /// The first element called `name`, without what is in it. This reads no
    /// further than its start.
    pub(crate) fn first(source: &str, name: &str) -> Result<Option<Self>, DocumentError> {
        let mut reader = Reader::from_str(source.trim_start_matches('\u{feff}'));

        loop {
            match reader.read_event()? {
                Event::Start(start) | Event::Empty(start) if start.local_name().as_ref() == name.as_bytes() => {
                    return Self::new(&start).map(Some);
                }
                Event::Eof => return Ok(None),
                _ => {}
            }
        }
    }

    /// Keep the elements inside this one that `is_kept` says yes to. It is
    /// asked about the inner ones first.
    pub(crate) fn retain(&mut self, is_kept: &mut impl FnMut(&Self) -> bool) {
        self.children.retain_mut(|child| {
            child.retain(is_kept);
            is_kept(child)
        });
    }

    /// Hand every attribute in this element and the ones inside it to `visit`,
    /// with its value.
    pub(crate) fn each_value(&self, visit: &mut impl FnMut(&str, &str)) {
        for (attribute, value) in &self.attributes {
            visit(attribute, value);
        }
        for child in &self.children {
            child.each_value(visit);
        }
    }

    /// Add what `other` has and this element has not. Two elements inside are
    /// the same one if they have the same name and the same identifier. Of two
    /// different values this one's stays.
    pub(crate) fn merge(&mut self, other: Self) {
        fn key(element: &Element) -> (&str, Option<&str>) {
            const IDENTIFIERS: [&str; 4] = ["Id", "RefId", "Identifier", "AttributeName"];
            let identifier = IDENTIFIERS.iter().find_map(|name| element.attributes.get(*name));

            (&element.name, identifier.map(String::as_str))
        }

        for (attribute, value) in other.attributes {
            self.attributes.entry(attribute).or_insert(value);
        }
        for child in other.children {
            match self.children.iter_mut().find(|known| key(known) == key(&child)) {
                Some(known) => known.merge(child),
                None => self.children.push(child),
            }
        }
    }

    /// Read the children called `name`.
    pub(crate) fn take_all(&mut self, name: &str) -> Vec<Element> {
        let (taken, left) = std::mem::take(&mut self.children).into_iter().partition(|child| child.name == name);
        self.children = left;

        taken
    }

    /// The children called `item` in the children called `list`. What else a
    /// list has stays with it.
    pub(crate) fn take_list(&mut self, list: &str, item: &str) -> Vec<Element> {
        self.children.iter_mut().filter(|child| child.name == list).flat_map(|list| list.take_all(item)).collect()
    }

    /// Read a text. An empty one says nothing.
    pub(crate) fn take(&mut self, attribute: &str) -> Option<String> {
        self.attributes.remove(attribute).filter(|value| !value.is_empty())
    }

    pub(crate) fn named(name: &str) -> Self {
        Self { name: name.to_owned(), ..Self::default() }
    }

    pub(crate) fn with(mut self, attribute: &str, value: impl ToString) -> Self {
        self.attributes.insert(attribute.to_owned(), value.to_string());
        self
    }

    pub(crate) fn maybe(self, attribute: &str, value: Option<impl ToString>) -> Self {
        match value {
            Some(value) => self.with(attribute, value),
            None => self,
        }
    }

    pub(crate) fn child(self, child: Element) -> Self {
        self.children([child])
    }

    pub(crate) fn children(mut self, children: impl IntoIterator<Item = Element>) -> Self {
        self.children.extend(children);
        self
    }

    /// `items` in an element of their own. The schema has no empty lists.
    pub(crate) fn list(self, name: &str, items: impl IntoIterator<Item = Element>) -> Self {
        let list = Self::named(name).children(items);

        if list.children.is_empty() { self } else { self.child(list) }
    }

    /// The document that [`parse`](Self::parse) read, whose only child is the
    /// root.
    pub(crate) fn to_document(&self) -> String {
        let root: String = self.children.iter().map(Self::to_xml).collect();

        format!("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n{root}")
    }

    /// This element alone.
    pub(crate) fn to_xml(&self) -> String {
        let mut output = String::new();
        self.write(&mut output, 0);

        output
    }

    fn write(&self, output: &mut String, depth: usize) {
        let indent = "  ".repeat(depth);

        write!(output, "{indent}<{}", self.name).expect("a String takes everything");
        for (name, value) in &self.attributes {
            write!(output, " {name}=\"{}\"", escaped(value)).expect("a String takes everything");
        }
        if self.children.is_empty() && self.text.is_empty() {
            output.push_str(" />\n");
            return;
        }

        output.push('>');
        output.push_str(&escaped(&self.text));
        if !self.children.is_empty() {
            output.push('\n');
            for child in &self.children {
                child.write(output, depth + 1);
            }
            output.push_str(&indent);
        }
        writeln!(output, "</{}>", self.name).expect("a String takes everything");
    }
}

/// `text` as the value of an attribute. A reader makes spaces of line breaks
/// and tabs that are not escaped. The other control characters cannot be in a
/// document at all, not even escaped, and are left out.
fn escaped(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            '\n' => output.push_str("&#xA;"),
            '\r' => output.push_str("&#xD;"),
            '\t' => output.push_str("&#x9;"),
            '\0'..='\u{1f}' | '\u{fffe}' | '\u{ffff}' => {}
            _ => output.push(character),
        }
    }

    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_documents_become_one() {
        let mut document = Element::parse(r#"<List><Item Id="1" Name="Lamp"><Part Id="a"/></Item></List>"#)
            .expect("the document is complete");
        let other =
            r#"<List><Item Id="1" Name="Light" Size="2"><Part Id="b"/></Item><Item Id="2">A &amp; B</Item></List>"#;
        document.merge(Element::parse(other).expect("the document is complete"));

        let expected = r#"<List><Item Id="1" Name="Lamp" Size="2"><Part Id="a"/><Part Id="b"/></Item><Item Id="2">A &amp; B</Item></List>"#;
        assert_eq!(document, Element::parse(expected).expect("the document is complete"));

        let written = Element::parse(&document.to_document()).expect("what is written can be read");
        assert_eq!(written, document);
    }
}
