//! The attributes in a declaration's body, and editing them.
//!
//! Most declarations carry some: a name, a description, a place. What a part
//! of a project says of itself is written as [`Written`], and that is all there
//! is to know about it, for a new declaration as for a change of one. A change
//! compares what is written with what shall be: a value is replaced where it
//! stands, a value that goes takes its declaration with it, and a new one is
//! put in the order of [`AttributeKeyword`] at the head of the body. Nothing
//! else of the body changes.

use std::collections::{BTreeMap, BTreeSet};

use super::render::{declaration_indent, quote, removal_span};
use super::render_topology::{apply, last_child, line_end, line_start, with_leading_comments};
use crate::model::{AttributeKeyword, AttributeSpans};
use crate::{
    Completion, DeviceDetails, GroupAddressStyle, Labels, ObjectTexts, ProjectInformation, SourceSpan, SpaceDetails,
    SpaceId,
};

/// The attributes that something has, each with its value as it is written in
/// the source. What is empty, off or left open is not in it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Written(BTreeMap<AttributeKeyword, String>);

impl Written {
    /// A text, which says nothing where it is blank.
    pub(super) fn text(mut self, keyword: AttributeKeyword, text: Option<&str>) -> Self {
        if let Some(text) = text.filter(|text| !text.trim().is_empty()) {
            self.0.insert(keyword, quote(text));
        }

        self
    }

    pub(super) fn word(mut self, keyword: AttributeKeyword, word: Option<String>) -> Self {
        self.0.extend(word.map(|word| (keyword, word)));
        self
    }

    pub(super) fn switch(self, keyword: AttributeKeyword, is_on: bool) -> Self {
        self.word(keyword, is_on.then(|| "true".to_owned()))
    }

    pub(super) fn labels(self, labels: &Labels) -> Self {
        let completion = Some(labels.completion).filter(|completion| *completion != Completion::Undefined);

        self.net_labels(labels).word(AttributeKeyword::Completion, completion.map(|it| it.as_str().to_owned()))
    }

    /// The labels of something that is never completed, such as a net.
    pub(super) fn net_labels(self, labels: &Labels) -> Self {
        self.text(AttributeKeyword::Name, labels.name.as_deref())
            .text(AttributeKeyword::Description, labels.description.as_deref())
            .text(AttributeKeyword::Comment, labels.comment.as_deref())
    }

    /// The labels of an area, line or segment, which has its name in its head.
    pub(super) fn notes(labels: &Labels) -> Self {
        let mut written = Self::default().labels(labels);
        written.0.remove(&AttributeKeyword::Name);

        written
    }

    pub(super) fn location(self, location: Option<&SpaceId>) -> Self {
        self.word(AttributeKeyword::Location, location.map(ToString::to_string))
    }

    /// What a device says in attributes. Its trades and interfaces are
    /// declarations of their own.
    pub(super) fn device(labels: &Labels, location: Option<&SpaceId>, details: &DeviceDetails) -> Self {
        Self::default()
            .labels(labels)
            .location(location)
            .text(AttributeKeyword::InstallationHints, details.installation_hints.as_deref())
            .switch(AttributeKeyword::Broken, details.is_broken)
    }

    pub(super) fn space(labels: &Labels, details: &SpaceDetails) -> Self {
        Self::numbered(labels, details.number.as_deref())
            .text(AttributeKeyword::Usage, details.usage.as_deref())
            .word(AttributeKeyword::DefaultLine, details.default_line.map(|(area, line)| format!("{area}.{line}")))
    }

    /// A function or a trade.
    pub(super) fn numbered(labels: &Labels, number: Option<&str>) -> Self {
        Self::default().labels(labels).text(AttributeKeyword::Number, number)
    }

    pub(super) fn object(texts: &ObjectTexts) -> Self {
        Self::default()
            .text(AttributeKeyword::Name, texts.name.as_deref())
            .text(AttributeKeyword::FunctionText, texts.function.as_deref())
            .text(AttributeKeyword::Description, texts.description.as_deref())
            .word(AttributeKeyword::DataType, texts.dpt.clone())
    }

    pub(super) fn information(information: &ProjectInformation) -> Self {
        let style = Some(information.group_address_style).filter(|style| *style != GroupAddressStyle::default());

        Self::numbered(&information.labels, information.number.as_deref())
            .text(AttributeKeyword::Contract, information.contract.as_deref())
            .text(AttributeKeyword::Start, information.start.as_deref())
            .text(AttributeKeyword::End, information.end.as_deref())
            .word(AttributeKeyword::GroupAddressStyle, style.map(|style| style.as_str().to_owned()))
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The declarations, in the order they are written.
    pub(super) fn declarations(&self) -> Vec<String> {
        self.0.iter().map(|(keyword, value)| format!("{} {value}", keyword.as_str())).collect()
    }
}

/// A change of the attributes of one declaration.
pub(super) struct AttributeEdit<'s> {
    container: SourceSpan,
    spans: &'s AttributeSpans,
    current: Written,
    wanted: Written,
}

impl<'s> AttributeEdit<'s> {
    /// Have the declaration at `container` say `wanted` instead of `current`.
    /// What is in neither stays as it is.
    pub(super) fn new(container: SourceSpan, spans: &'s AttributeSpans, current: Written, wanted: Written) -> Self {
        Self { container, spans, current, wanted }
    }

    /// The replacements which make this edit, for [`apply`]. `prefix` is the
    /// indentation of an item in a body that has none to copy it from.
    pub(super) fn replacements(&self, source: &str, prefix: &str) -> Vec<(SourceSpan, String)> {
        let mut replacements = Vec::new();
        let mut added_to_empty_body = String::new();
        let mut preceding = None;

        let keywords: BTreeSet<_> =
            self.spans.declared.keys().chain(self.current.0.keys()).chain(self.wanted.0.keys()).copied().collect();

        for keyword in keywords {
            let spans = self.spans.get(keyword);
            let (current, wanted) = (self.current.0.get(&keyword), self.wanted.0.get(&keyword));

            match (wanted, spans) {
                _ if wanted == current => {}
                (Some(value), Some(spans)) => replacements.push((spans.value, value.clone())),
                (Some(value), None) => {
                    let declaration = format!("{} {value}", keyword.as_str());

                    match (preceding, self.spans.first_item) {
                        (Some(preceding), _) => replacements.push(insert_after(source, preceding, &[declaration])),
                        (None, Some(first)) => replacements.push(insert_before(source, first, &declaration)),
                        (None, None) => added_to_empty_body.push_str(&format!("{prefix}{declaration}\n")),
                    }
                }
                (None, Some(spans)) => replacements.push((removal_span(source, spans.declaration), String::new())),
                (None, None) => {}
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
