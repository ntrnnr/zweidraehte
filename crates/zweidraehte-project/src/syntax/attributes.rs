//! Editing the attributes in a declaration's body.
//!
//! A net, a device and a space each carry `name`, `description` and
//! `comment`, a device a `location`, and a net can be `central` and
//! `unfiltered`. They are changed the same way
//! everywhere: a value is replaced where it stands, a value that goes takes
//! its declaration with it, and a new one is put in the fixed order name,
//! description, comment, location, central, unfiltered at the head of the body. Nothing else of
//! the body changes.

use super::render::{declaration_indent, quote, removal_span};
use super::render_topology::{apply, last_child, line_end, line_start, with_leading_comments};
use crate::model::{AttributeSpans, DeclarationSpans};
use crate::{Labels, SourceSpan, SpaceId};

/// What is to become of one attribute.
enum Change {
    Keep,
    Remove,
    /// The new value as it is written in the source.
    Set(String),
}

struct Attribute {
    keyword: &'static str,
    spans: Option<DeclarationSpans>,
    change: Change,
}

/// The attributes of one declaration, as they are and as they shall be.
pub(super) struct AttributeEdit {
    container: SourceSpan,
    first_item: Option<SourceSpan>,
    attributes: [Attribute; 6],
}

impl AttributeEdit {
    /// An edit of the declaration at `container` which changes nothing yet.
    pub(super) fn new(container: SourceSpan, spans: &AttributeSpans) -> Self {
        let keep = |keyword, spans| Attribute { keyword, spans, change: Change::Keep };

        Self {
            container,
            first_item: spans.first_item,
            attributes: [
                keep("name", spans.name),
                keep("description", spans.description),
                keep("comment", spans.comment),
                keep("location", spans.location),
                keep("central", spans.central),
                keep("unfiltered", spans.unfiltered),
            ],
        }
    }

    pub(super) fn labels(mut self, current: &Labels, wanted: &Labels) -> Self {
        let pairs = [
            (&current.name, &wanted.name),
            (&current.description, &wanted.description),
            (&current.comment, &wanted.comment),
        ];

        for (attribute, (current, wanted)) in self.attributes.iter_mut().zip(pairs) {
            attribute.change = match written_label(wanted) {
                wanted if wanted == current.as_deref() => Change::Keep,
                Some(wanted) => Change::Set(quote(wanted)),
                None => Change::Remove,
            };
        }

        self
    }

    pub(super) fn location(mut self, current: Option<&SpaceId>, wanted: Option<&SpaceId>) -> Self {
        self.attributes[3].change = match wanted {
            wanted if wanted == current => Change::Keep,
            Some(wanted) => Change::Set(wanted.to_string()),
            None => Change::Remove,
        };

        self
    }

    pub(super) fn central(mut self, current: bool, wanted: bool) -> Self {
        self.attributes[4].change = switched(current, wanted);
        self
    }

    pub(super) fn unfiltered(mut self, current: bool, wanted: bool) -> Self {
        self.attributes[5].change = switched(current, wanted);
        self
    }

    /// The replacements which make this edit, for [`apply`]. `prefix` is the
    /// indentation of an item in a body that has none to copy it from.
    pub(super) fn replacements(&self, source: &str, prefix: &str) -> Vec<(SourceSpan, String)> {
        let mut replacements = Vec::new();
        let mut added_to_empty_body = String::new();
        let mut preceding = None;

        for Attribute { keyword, spans, change } in &self.attributes {
            match (change, spans) {
                (Change::Set(value), Some(spans)) => replacements.push((spans.value, value.clone())),
                (Change::Set(value), None) => {
                    let declaration = format!("{keyword} {value}");

                    match (preceding, self.first_item) {
                        (Some(preceding), _) => replacements.push(insert_after(source, preceding, &[declaration])),
                        (None, Some(first)) => replacements.push(insert_before(source, first, &declaration)),
                        (None, None) => added_to_empty_body.push_str(&format!("{prefix}{declaration}\n")),
                    }
                }
                (Change::Remove, Some(spans)) => {
                    replacements.push((removal_span(source, spans.declaration), String::new()));
                }
                (Change::Remove, None) | (Change::Keep, _) => {}
            }

            preceding = spans.map(|spans| spans.declaration).or(preceding);
        }

        if !added_to_empty_body.is_empty() {
            let (at, text) = last_child(source, self.container, &added_to_empty_body);
            replacements.push((SourceSpan { start: at, end: at }, text));
        }

        replacements
    }

    pub(super) fn render(&self, source: &str, prefix: &str) -> String {
        apply(source, self.replacements(source, prefix))
    }
}

/// What is off is not written at all.
fn switched(current: bool, wanted: bool) -> Change {
    match wanted {
        wanted if wanted == current => Change::Keep,
        true => Change::Set("true".to_owned()),
        false => Change::Remove,
    }
}

/// A label as it is stored: one that is blank is none.
fn written_label(label: &Option<String>) -> Option<&str> {
    label.as_deref().filter(|label| !label.trim().is_empty())
}

/// The declarations of `labels`, in the order they are written.
pub(super) fn label_declarations(labels: &Labels) -> Vec<String> {
    [("name", &labels.name), ("description", &labels.description), ("comment", &labels.comment)]
        .into_iter()
        .filter_map(|(keyword, label)| Some(format!("{keyword} {}", quote(written_label(label)?))))
        .collect()
}

/// Each on a line of its own under `item` where `item` is alone on its line,
/// behind it where the two share the line with something else.
pub(super) fn insert_after(source: &str, item: SourceSpan, declarations: &[String]) -> (SourceSpan, String) {
    let rest = source[item.end..line_end(source, item.end)].trim();
    let alone = rest.is_empty() || rest.starts_with('#') || rest.starts_with("//");

    let (at, text) = match declaration_indent(source, item) {
        Some((_, prefix)) if alone => {
            let at = line_end(source, item.end);
            // The last line of a source need not end in a line break.
            let newline = if source[..at].ends_with('\n') { "" } else { "\n" };
            let lines: String = declarations.iter().map(|declaration| format!("{prefix}{declaration}\n")).collect();

            (at, format!("{newline}{lines}"))
        }
        _ => (item.end, declarations.iter().map(|declaration| format!(" {declaration}")).collect()),
    };

    (SourceSpan { start: at, end: at }, text)
}

/// Above `item` and the comments that describe it, or right before it where
/// it shares its line.
fn insert_before(source: &str, item: SourceSpan, declaration: &str) -> (SourceSpan, String) {
    let (at, text) = match declaration_indent(source, item) {
        Some((_, prefix)) => {
            let described = with_leading_comments(source, item);
            (line_start(source, described.start), format!("{prefix}{declaration}\n"))
        }
        None => (item.start, format!("{declaration} ")),
    };

    (SourceSpan { start: at, end: at }, text)
}
