//! Edits of what a project keeps beside its devices and addresses: its own
//! information, the functions of its spaces, its trades, and what is said of an
//! area, a line or a segment.
//!
//! As with the building, these return new source and write nothing, touch only
//! the declarations they are about, and change nothing a device is loaded with.

use std::collections::BTreeSet;

use super::AuthoredProject;
use super::attributes::{AttributeEdit, Written, insert_after};
use super::parser::task_state;
use super::render::{RenderError, appended, quote};
use super::render_topology::{apply, insert_before_declaration, last_child, line_end, relocate, removals};
use crate::model::AttributeSpans;
use crate::{
    Function, FunctionId, FunctionPoint, Labels, ProjectDeviceId, ProjectInformation, SegmentRef, SourceSpan, SpaceId,
    Task, Trade, TradeId,
};

/// What a function is to be. Its space, [`AuthoredProject::render_function_move`]
/// changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionDraft {
    pub id: FunctionId,
    /// As with [`Function::kind`].
    pub kind: String,
    pub labels: Labels,
    pub number: Option<String>,
    pub points: Vec<FunctionPoint>,
}

impl From<&Function> for FunctionDraft {
    fn from(function: &Function) -> Self {
        Self {
            id: function.id.clone(),
            kind: function.kind.clone(),
            labels: function.labels.clone(),
            number: function.number.clone(),
            points: function.points.clone(),
        }
    }
}

/// What a trade is to be. What it is in, [`AuthoredProject::render_trade_move`]
/// changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TradeDraft {
    pub id: TradeId,
    pub labels: Labels,
    pub number: Option<String>,
}

/// A part of the topology that something can be said about. Exhaustive by
/// design: these are the levels of an individual address, and the segments of a
/// line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TopologyPart {
    Area(u8),
    /// The area and the line.
    Line(u8, u8),
    /// A segment behind a segment coupler. The main one is the line itself.
    Segment(SegmentRef),
}

impl AuthoredProject {
    // ========================================================================
    // The project
    // ========================================================================

    /// Change what the project says about itself.
    pub fn render_information_update(&self, information: &ProjectInformation) -> Result<String, RenderError> {
        if *information == self.information {
            return Ok(self.source.clone());
        }

        let Some(spans) = &self.information_spans else {
            let first = (self.group_ranges.values().map(|range| range.span))
                .chain(self.nets.values().map(|net| net.address_decl_span.min(net.span)))
                .chain(self.spaces.values().map(|space| space.span))
                .chain(self.trades.values().map(|trade| trade.span))
                .chain(self.external_senders.values().map(|sender| sender.span))
                .chain(self.areas.iter().map(|area| area.span))
                .min();
            let block = render_information(information);
            let (at, text) = match first {
                Some(first) => insert_before_declaration(&self.source, first, &format!("{block}\n")),
                None => appended(&self.source, &block),
            };

            return Ok(apply(&self.source, vec![(SourceSpan { start: at, end: at }, text)]));
        };

        let mut replacements = AttributeEdit::new(
            spans.span,
            &spans.attributes,
            Written::information(&self.information),
            Written::information(information),
        )
        .replacements(&self.source, &self.child_prefix(spans.span));

        let tasks: Vec<_> = information.tasks.iter().map(task_declaration).collect();
        let current: Vec<_> = self.information.tasks.iter().map(task_declaration).collect();
        replacements.extend(self.list_replacements(spans.span, &spans.tasks, &current, &tasks));

        Ok(apply(&self.source, replacements))
    }

    /// Make the declarations at `spans`, which say `current`, say `wanted`.
    /// They are a list in the container `within`: those that stay the same at
    /// its start and end are left alone, with the comments around them.
    fn list_replacements(
        &self,
        within: SourceSpan,
        spans: &[SourceSpan],
        current: &[String],
        wanted: &[String],
    ) -> Vec<(SourceSpan, String)> {
        let head = current.iter().zip(wanted).take_while(|(current, wanted)| current == wanted).count();
        let tail = current[head..]
            .iter()
            .rev()
            .zip(wanted[head..].iter().rev())
            .take_while(|(current, wanted)| current == wanted)
            .count();
        let (current_end, wanted_end) = (current.len() - tail, wanted.len() - tail);
        let replaced = (current_end - head).min(wanted_end - head);

        // What takes the place of something stands where that stood. The rest
        // is deleted, or goes behind what is there.
        let mut replacements: Vec<_> =
            (head..head + replaced).map(|index| (spans[index], wanted[index].clone())).collect();
        replacements.extend(removals(&self.source, spans[head + replaced..current_end].iter().copied()));

        let new = &wanted[head + replaced..wanted_end];
        if new.is_empty() {
            return replacements;
        }
        replacements.push(match (head + replaced).checked_sub(1) {
            Some(before) => insert_after(&self.source, spans[before], new),
            None => {
                let prefix = self.child_prefix(within);
                let block: String = new.iter().map(|declaration| format!("{prefix}{declaration}\n")).collect();
                let (at, text) = match spans.first() {
                    Some(first) => insert_before_declaration(&self.source, *first, &block),
                    None => last_child(&self.source, within, &block),
                };

                (SourceSpan { start: at, end: at }, text)
            }
        });

        replacements
    }

    // ========================================================================
    // Topology
    // ========================================================================

    /// Change the description, the comment and the completion of a part of the
    /// topology. Its name is not among them: it goes with the number.
    pub fn render_topology_labels_update(&self, part: TopologyPart, labels: &Labels) -> Result<String, RenderError> {
        let (span, spans, current): (_, &AttributeSpans, _) = match part {
            TopologyPart::Area(number) => {
                let area = self.unique_area_for_edit(number)?;
                (area.span, &area.attributes, &area.labels)
            }
            TopologyPart::Line(area, line) => {
                let (_, line) = self.unique_line_for_edit(area, line)?;
                (line.span, &line.attributes, &line.labels)
            }
            TopologyPart::Segment(at) => {
                let (_, segment) = self.segment_for_edit(at.area, at.line, at.segment)?;
                (segment.span, &segment.attributes, &segment.labels)
            }
        };

        Ok(AttributeEdit::new(span, spans, Written::notes(current), Written::notes(labels))
            .render(&self.source, &self.child_prefix(span)))
    }

    // ========================================================================
    // Functions
    // ========================================================================

    /// Add a function as the last one of `space`, ahead of the spaces in it.
    pub fn render_function_add(&self, space: &SpaceId, draft: &FunctionDraft) -> Result<String, RenderError> {
        self.check_function(draft)?;
        if self.functions.contains_key(&draft.id) {
            return Err(RenderError::Duplicate(format!("function `{}`", draft.id)));
        }

        let prefix = self.child_prefix(self.space_for_edit(space)?.span);
        let (at, text) = self.last_function_in(space, &render_function(draft, &prefix, &self.indent_step()))?;

        Ok(apply(&self.source, vec![(SourceSpan { start: at, end: at }, text)]))
    }

    /// Change everything but the identifier of the function `draft` names.
    pub fn render_function_update(&self, draft: &FunctionDraft) -> Result<String, RenderError> {
        self.check_function(draft)?;
        let function = self.function_for_edit(&draft.id)?;

        let mut replacements = AttributeEdit::new(
            function.span,
            &function.attributes,
            Written::numbered(&function.labels, function.number.as_deref()),
            Written::numbered(&draft.labels, draft.number.as_deref()),
        )
        .replacements(&self.source, &self.child_prefix(function.span));

        let current: Vec<_> = function.points.iter().map(point_declaration).collect();
        let points: Vec<_> = draft.points.iter().map(point_declaration).collect();
        replacements.extend(self.list_replacements(function.span, &function.point_spans, &current, &points));

        if function.kind != draft.kind {
            replacements.push((function.kind_span, draft.kind.clone()));
        }

        Ok(apply(&self.source, replacements))
    }

    /// Make a function one of another space.
    pub fn render_function_move(&self, id: &FunctionId, space: &SpaceId) -> Result<String, RenderError> {
        let function = self.function_for_edit(id)?;
        if function.space == *space {
            return Ok(self.source.clone());
        }
        let prefix = self.child_prefix(self.space_for_edit(space)?.span);

        relocate(&self.source, function.span, &[], &prefix, |block| self.last_function_in(space, block))
    }

    pub fn render_function_remove(&self, id: &FunctionId) -> Result<String, RenderError> {
        let function = self.function_for_edit(id)?;

        Ok(apply(&self.source, removals(&self.source, [function.span])))
    }

    fn function_for_edit(&self, id: &FunctionId) -> Result<&Function, RenderError> {
        self.functions.get(id).ok_or_else(|| RenderError::UnknownFunction(id.clone()))
    }

    fn check_function(&self, draft: &FunctionDraft) -> Result<(), RenderError> {
        // The type is a word in the source, with the rule that all of them have.
        if FunctionId::new(draft.kind.as_str()).is_err() {
            return Err(RenderError::InvalidFunctionType(draft.kind.clone()));
        }

        match draft.points.iter().find(|point| !self.nets.contains_key(&point.net)) {
            Some(point) => Err(RenderError::UnknownNet(point.net.clone())),
            None => Ok(()),
        }
    }

    /// Where `block` goes as the last function of `space`, and the text to
    /// insert there: behind the last one, and ahead of the spaces in it where it
    /// has none.
    fn last_function_in(&self, space: &SpaceId, block: &str) -> Result<(usize, String), RenderError> {
        let source = &self.source;
        let functions = self.functions.values().filter(|function| function.space == *space);
        let spaces = self.spaces.values().filter(|inner| inner.parent.as_ref() == Some(space));
        let within = self.space_for_edit(space)?.span;

        Ok(match functions.map(|function| function.span).max() {
            // One that shares its line with others gives no place for a line.
            Some(last) if source[last.end..line_end(source, last.end)].trim().is_empty() => {
                (line_end(source, last.end), block.to_owned())
            }
            Some(_) => last_child(source, within, block),
            None => match spaces.map(|space| space.span).min() {
                Some(first) => insert_before_declaration(source, first, block),
                None => last_child(source, within, block),
            },
        })
    }

    // ========================================================================
    // Trades
    // ========================================================================

    /// Add an empty trade as the last one in `parent`, or at the top.
    pub fn render_trade_add(&self, parent: Option<&TradeId>, draft: &TradeDraft) -> Result<String, RenderError> {
        if self.trades.contains_key(&draft.id) {
            return Err(RenderError::Duplicate(format!("trade `{}`", draft.id)));
        }

        let block = render_trade(draft, &self.trade_prefix(parent)?, &self.indent_step(), "");
        let (at, text) = self.last_trade_in(parent, &block)?;

        Ok(apply(&self.source, vec![(SourceSpan { start: at, end: at }, text)]))
    }

    /// Change the labels and the number of the trade `draft` names.
    pub fn render_trade_update(&self, draft: &TradeDraft) -> Result<String, RenderError> {
        let trade = self.trade_for_edit(&draft.id)?;

        Ok(AttributeEdit::new(
            trade.span,
            &trade.attributes,
            Written::numbered(&trade.labels, trade.number.as_deref()),
            Written::numbered(&draft.labels, draft.number.as_deref()),
        )
        .render(&self.source, &self.child_prefix(trade.span)))
    }

    /// Put a trade, with everything in it, last in `parent` or at the top.
    pub fn render_trade_move(&self, id: &TradeId, parent: Option<&TradeId>) -> Result<String, RenderError> {
        let trade = self.trade_for_edit(id)?;

        if let Some(parent) = parent {
            self.trade_for_edit(parent)?;
            if self.is_trade_within(parent, id) {
                return Err(RenderError::TradeInItself(id.clone()));
            }
        }
        if trade.parent.as_ref() == parent {
            return Ok(self.source.clone());
        }

        relocate(&self.source, trade.span, &[], &self.trade_prefix(parent)?, |block| self.last_trade_in(parent, block))
    }

    /// Delete a trade with the trades in it. The devices in them stay in the
    /// project.
    pub fn render_trade_remove(&self, id: &TradeId) -> Result<String, RenderError> {
        let trade = self.trade_for_edit(id)?;
        let memberships = self.devices.values().flat_map(|device| {
            let trades = device.details.trades.iter().zip(&device.trade_spans);
            trades.filter(|(trade, _)| self.is_trade_within(trade, id)).map(|(_, span)| *span)
        });

        Ok(apply(&self.source, removals(&self.source, memberships.chain([trade.span]))))
    }

    /// Put every device in `devices` in `trade`, or take it out.
    pub fn render_trade_membership(
        &self,
        devices: &[ProjectDeviceId],
        trade: &TradeId,
        is_member: bool,
    ) -> Result<String, RenderError> {
        self.trade_for_edit(trade)?;
        let mut replacements = Vec::new();

        // A device named twice would be in the trade twice.
        for id in devices.iter().collect::<BTreeSet<_>>() {
            let device = self.devices.get(id).ok_or_else(|| RenderError::UnknownDevice(id.clone()))?;
            let position = device.details.trades.iter().position(|current| current == trade);

            match (position, is_member) {
                (Some(position), false) => {
                    replacements.extend(removals(&self.source, [device.trade_spans[position]]));
                }
                (None, true) => {
                    let behind = device.trade_spans.last().copied().unwrap_or(device.address_decl_span);
                    replacements.push(insert_after(&self.source, behind, &[format!("trade {trade}")]));
                }
                _ => {}
            }
        }

        Ok(apply(&self.source, replacements))
    }

    fn trade_for_edit(&self, id: &TradeId) -> Result<&Trade, RenderError> {
        self.trades.get(id).ok_or_else(|| RenderError::UnknownTrade(id.clone()))
    }

    /// Whether `inner` is `outer` or in it.
    fn is_trade_within(&self, inner: &TradeId, outer: &TradeId) -> bool {
        std::iter::successors(self.trades.get(inner), |trade| self.trades.get(trade.parent.as_ref()?))
            .any(|trade| trade.id == *outer)
    }

    fn trade_prefix(&self, parent: Option<&TradeId>) -> Result<String, RenderError> {
        Ok(match parent {
            Some(parent) => self.child_prefix(self.trade_for_edit(parent)?.span),
            None => String::new(),
        })
    }

    /// Where `block` goes as the last trade in `parent`, and the text to insert
    /// there. At the top that is behind the last trade, and before the topology
    /// in a project that has none.
    fn last_trade_in(&self, parent: Option<&TradeId>, block: &str) -> Result<(usize, String), RenderError> {
        if let Some(parent) = parent {
            return Ok(last_child(&self.source, self.trade_for_edit(parent)?.span, block));
        }

        let last = self.trades.values().filter(|trade| trade.parent.is_none()).map(|trade| trade.span).max();

        Ok(self.at_the_top(last, block))
    }

    /// Where `block` goes behind `last` at the top of the project. Without a
    /// `last` that is before the topology.
    pub(super) fn at_the_top(&self, last: Option<SourceSpan>, block: &str) -> (usize, String) {
        if let Some(last) = last {
            let at = line_end(&self.source, last.end);
            let newline = if self.source[..at].ends_with('\n') { "" } else { "\n" };

            return (at, format!("{newline}\n{block}"));
        }

        match self.areas.iter().map(|area| area.span).min() {
            Some(first) => insert_before_declaration(&self.source, first, &format!("{block}\n")),
            None => appended(&self.source, block),
        }
    }
}

// ================================================================================
// Declarations
// ================================================================================

/// The `project` block, or nothing where there is nothing to say.
pub(super) fn render_information(information: &ProjectInformation) -> String {
    let declarations = Written::information(information).declarations();
    let lines = declarations.into_iter().chain(information.tasks.iter().map(task_declaration));
    let body: String = lines.map(|declaration| format!("    {declaration}\n")).collect();

    if body.is_empty() { body } else { format!("project {{\n{body}}}\n") }
}

fn task_declaration(task: &Task) -> String {
    let about = task.about.as_ref().map_or_else(String::new, |about| format!(" about {}", quote(about)));

    format!("todo {} {}{about}", task_state(task.is_done), quote(&task.text))
}

fn point_declaration(point: &FunctionPoint) -> String {
    let role = point.role.iter().map(|role| format!("role {} ", quote(role)));
    let name = point.name.iter().map(|name| format!("name {} ", quote(name)));
    let says: String = role.chain(name).collect();

    if says.is_empty() { format!("on {}", point.net) } else { format!("on {} {{ {says}}}", point.net) }
}

pub(super) fn render_function(draft: &FunctionDraft, prefix: &str, step: &str) -> String {
    let body: String = Written::numbered(&draft.labels, draft.number.as_deref())
        .declarations()
        .into_iter()
        .chain(draft.points.iter().map(point_declaration))
        .map(|declaration| format!("{prefix}{step}{declaration}\n"))
        .collect();

    format!("{prefix}function {} {} {{\n{body}{prefix}}}\n", draft.kind, draft.id)
}

/// A trade with `inner`, the declarations of the trades in it.
pub(super) fn render_trade(draft: &TradeDraft, prefix: &str, step: &str, inner: &str) -> String {
    let attributes: String = Written::numbered(&draft.labels, draft.number.as_deref())
        .declarations()
        .into_iter()
        .map(|declaration| format!("{prefix}{step}{declaration}\n"))
        .collect();

    format!("{prefix}trade {} {{\n{attributes}{inner}{prefix}}}\n", draft.id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Completion, GroupAddressStyle, NetId};

    const HOUSE: &str = r#"# the house
ga light = 1/0/1
ga dim = 1/0/2
net light { security plain }
net dim { security plain }

space building house {
    space room hall {
        name "Hall"

        # above the door
        function FT-1 lamp {
            name "Lamp" # LED
            # the push button
            on light { role "SwitchOnOff" }
        }

        space distribution_board board {
        }
    }
    space room attic {}
}

area 1 ground {
    line 1 main {
        medium tp1

        device switch {
            product package:"sha256:1111111111111111111111111111111111111111111111111111111111111111"
            catalog_item "M-00FA_H-1_P-1_CI-1"
            address 1.1.10 # by the door
            serial "00FA:00000001"
        }
    }
}
"#;

    fn parsed(source: impl Into<String>) -> AuthoredProject {
        let source = source.into();
        AuthoredProject::parse(source.clone()).unwrap_or_else(|error| panic!("{error}\n{source}"))
    }

    fn id<T: std::str::FromStr<Err: std::fmt::Debug>>(id: &str) -> T {
        id.parse().expect("test identifier")
    }

    fn named(name: &str) -> Labels {
        Labels { name: Some(name.into()), ..Labels::default() }
    }

    fn point(net: &str) -> FunctionPoint {
        FunctionPoint { net: id(net), role: None, name: None }
    }

    #[test]
    fn the_project_block_comes_first_and_is_changed_in_place() {
        let task = |text: &str, is_done| Task { text: text.into(), is_done, about: None };
        let mut information = ProjectInformation {
            labels: Labels { completion: Completion::Editing, ..named("House") },
            number: Some("26-7".into()),
            tasks: vec![task("Label the board", false), task("Order the lamps", true)],
            ..ProjectInformation::default()
        };

        let project = parsed(parsed(HOUSE).render_information_update(&information).expect("it is written"));
        assert_eq!(project.information, information);
        assert!(
            project.source().starts_with(
                "project {\n    name \"House\"\n    number \"26-7\"\n    completion editing\n    todo open \"Label the board\"\n    todo done \"Order the lamps\"\n}\n\n# the house\n"
            ),
            "{}",
            project.source()
        );

        // A comment stays with its task, whatever happens around it.
        let commented = project.source().replace("    todo done", "    # by phone\n    todo done");
        information.tasks[0].is_done = true;
        information.tasks.push(Task { about: Some("Hall".into()), ..task("Paint", false) });
        information.number = None;
        information.group_address_style = GroupAddressStyle::Free;

        let project = parsed(parsed(commented).render_information_update(&information).expect("it is changed"));
        assert_eq!(project.information, information);
        assert!(
            project.source().contains(
                "    group_address_style free\n    todo done \"Label the board\"\n    # by phone\n    todo done \"Order the lamps\"\n    todo open \"Paint\" about \"Hall\"\n}\n"
            ),
            "{}",
            project.source()
        );

        information.tasks.clear();
        let project = parsed(project.render_information_update(&information).expect("the tasks go"));
        assert_eq!(project.information, information);

        information.tasks.push(task("Start again", false));
        let project = parsed(project.render_information_update(&information).expect("there is one again"));
        assert_eq!(project.information, information);
    }

    #[test]
    fn a_function_is_added_changed_moved_and_removed() {
        let project = parsed(HOUSE);
        let (hall, attic): (SpaceId, SpaceId) = (id("hall"), id("attic"));
        let mut lamp = FunctionDraft::from(&project.functions[&id::<FunctionId>("lamp")]);
        assert_eq!((lamp.kind.as_str(), lamp.points[0].role.as_deref()), ("FT-1", Some("SwitchOnOff")));

        // What stays keeps its comments.
        lamp.kind = "FT-6".into();
        lamp.points.push(point("dim"));
        let changed = parsed(project.render_function_update(&lamp).expect("it is changed"));
        assert_eq!(FunctionDraft::from(&changed.functions[&lamp.id]), lamp);
        assert!(
            changed.source().contains(
                "        # above the door\n        function FT-6 lamp {\n            name \"Lamp\" # LED\n            # the push button\n            on light { role \"SwitchOnOff\" }\n            on dim\n        }\n"
            ),
            "{}",
            changed.source()
        );

        // The new one goes behind the one that is there, and ahead of the board.
        let blind = FunctionDraft { id: id("blind"), kind: "FT-7".into(), points: Vec::new(), ..lamp.clone() };
        let two = parsed(project.render_function_add(&hall, &blind).expect("there is room"));
        assert_eq!(two.functions_of(&hall), [id("lamp"), id("blind")]);
        assert!(two.source().find("FT-7") < two.source().find("distribution_board"));

        let moved = parsed(two.render_function_move(&id("lamp"), &attic).expect("the attic is there"));
        assert_eq!(moved.functions_of(&attic), [id("lamp")]);
        assert_eq!(moved.functions_of(&hall), [id("blind")]);
        assert!(moved.source().contains("        # above the door\n        function FT-1 lamp"), "{}", moved.source());

        let without = parsed(moved.render_function_remove(&id("lamp")).expect("it goes"));
        assert!(!without.source().contains("above the door"));

        // A net takes its points with it, and a space its functions.
        let nets = BTreeSet::from([id::<NetId>("light")]);
        assert!(parsed(project.render_net_remove(&nets).expect("it goes")).functions[&lamp.id].points.is_empty());
        assert!(parsed(project.render_space_remove(&hall).expect("it goes")).functions.is_empty());

        let wrong = FunctionDraft { points: vec![point("rain")], ..blind.clone() };
        assert!(matches!(project.render_function_add(&hall, &wrong), Err(RenderError::UnknownNet(_))));
        let wrong = FunctionDraft { kind: "a lamp".into(), ..blind };
        assert!(matches!(project.render_function_add(&hall, &wrong), Err(RenderError::InvalidFunctionType(_))));
    }

    #[test]
    fn trades_nest_and_devices_are_in_them() {
        let draft = |name: &str| TradeDraft { id: id(name), labels: named(name), number: None };
        let (electric, light, switch) = (id("electric"), id("light"), id("switch"));

        let project = parsed(parsed(HOUSE).render_trade_add(None, &draft("electric")).expect("the first one"));
        let project = parsed(project.render_trade_add(Some(&electric), &draft("light")).expect("one in it"));
        let project = parsed(project.render_trade_add(None, &draft("heating")).expect("one beside it"));
        assert!(
            project.source().contains(
                "}\n\ntrade electric {\n    name \"electric\"\n    trade light {\n        name \"light\"\n    }\n}\n\ntrade heating {\n    name \"heating\"\n}\n\narea 1"
            ),
            "{}",
            project.source()
        );

        let devices = [ProjectDeviceId::clone(&switch)];
        let project = parsed(project.render_trade_membership(&devices, &light, true).expect("it is there"));
        let project = parsed(project.render_trade_membership(&devices, &electric, true).expect("it is there"));
        assert!(
            project.source().contains(
                "address 1.1.10 # by the door\n            trade light\n            trade electric\n            serial"
            ),
            "{}",
            project.source()
        );
        let tree = project.trade_tree();
        assert_eq!((&tree[0].devices[..], &tree[0].trades[0].devices[..]), (&devices[..], &devices[..]));

        assert!(matches!(project.render_trade_move(&electric, Some(&light)), Err(RenderError::TradeInItself(_))));
        let moved = parsed(project.render_trade_move(&light, Some(&id("heating"))).expect("it is moved"));
        assert_eq!(moved.trades[&light].parent, Some(id("heating")));

        // What was in the trade goes, and so do the memberships of the device.
        let without = parsed(project.render_trade_remove(&electric).expect("it goes"));
        assert_eq!(without.trades.len(), 1);
        assert!(without.devices[&switch].details.trades.is_empty());
        let out = parsed(project.render_trade_membership(&devices, &light, false).expect("it is taken out"));
        assert_eq!(out.devices[&switch].details.trades, [electric]);
    }

    #[test]
    fn parts_of_the_topology_have_a_description() {
        let project = parsed(HOUSE);
        let labels = Labels {
            name: Some("not here".into()),
            description: Some("In the cellar".into()),
            completion: Completion::Tested,
            ..Labels::default()
        };

        let line = project.render_topology_labels_update(TopologyPart::Line(1, 1), &labels).expect("it is there");
        assert!(
            line.contains("    line 1 main {\n        description \"In the cellar\"\n        completion tested\n        medium tp1\n"),
            "{line}"
        );
        let area = parsed(line).render_topology_labels_update(TopologyPart::Area(1), &labels).expect("it is there");
        let tree = parsed(area.clone()).topology_tree();
        let expected = Labels { name: None, ..labels };
        assert_eq!((&tree[0].labels, &tree[0].lines[0].labels), (&expected, &expected));
        assert_eq!(tree[0].lines[0].devices, [id("switch")]);

        let nothing = Labels::default();
        let without = parsed(area).render_topology_labels_update(TopologyPart::Area(1), &nothing).expect("it goes");
        let without =
            parsed(without).render_topology_labels_update(TopologyPart::Line(1, 1), &nothing).expect("it goes");
        assert_eq!(without, HOUSE);
    }

    #[test]
    fn what_cannot_be_is_refused_where_it_stands() {
        for (source, message) in [
            ("project {} project {}", "only have one `project` block"),
            ("project { todo maybe \"x\" }", "unknown state of a task `maybe`"),
            ("project { completion soon }", "unknown completion `soon`"),
            ("trade a {} trade b { trade a {} }", "duplicate trade identifier `a`"),
            ("space room a { function FT-1 b {} function FT-2 b {} }", "duplicate function identifier `b`"),
            ("space room a { default_line 1.16 }", "area and line numbers are 0..15"),
        ] {
            let error = AuthoredProject::parse(source).expect_err(source);
            assert!(error.message.contains(message), "{source}: {error}");
        }

        let source = HOUSE.replace("address 1.1.10", "address 1.1.10 trade ghosts").replace("on light", "on rain");
        let project = parsed(source);
        let validated = project.validate_download().expect("neither stops a download");
        let messages: Vec<_> = validated.diagnostics().iter().map(|diagnostic| diagnostic.message.as_str()).collect();
        assert!(messages.iter().any(|message| message.contains("unknown trade `ghosts`")), "{messages:?}");
        assert!(messages.iter().any(|message| message.contains("unknown net `rain`")), "{messages:?}");
    }
}
