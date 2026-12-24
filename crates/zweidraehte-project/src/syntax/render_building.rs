//! Edits of what a project says for its reader: the building, where its
//! devices are in it, and the names of devices, nets and group ranges.
//!
//! Like the topology edits, these return new source and write nothing, and
//! touch only the declarations they are about. None of them changes what a
//! device is loaded with.

use std::collections::BTreeSet;

use super::AuthoredProject;
use super::attributes::{AttributeEdit, Written};
use super::render::{RenderError, append_block, quote};
use super::render_project::GroupRangeDraft;
use super::render_topology::{
    apply, insert_before_declaration, last_child, line_end, relocate, removals, remove_topology_declaration,
};
use crate::model::AttributeKeyword;
use crate::{
    GroupRange, Labels, NetId, ProjectDevice, ProjectDeviceId, SourceSpan, Space, SpaceDetails, SpaceId, SpaceKind,
};

/// What a space is to be. The identifier says which space it is and does
/// not change; where the space is, [`AuthoredProject::render_space_move`]
/// changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceDraft {
    pub id: SpaceId,
    pub kind: SpaceKind,
    pub labels: Labels,
    pub details: SpaceDetails,
}

impl AuthoredProject {
    // ========================================================================
    // Spaces
    // ========================================================================

    /// Add an empty space as the last one in `parent`, or at the top of the
    /// building.
    pub fn render_space_add(&self, parent: Option<&SpaceId>, draft: &SpaceDraft) -> Result<String, RenderError> {
        if self.spaces.contains_key(&draft.id) {
            return Err(RenderError::Duplicate(format!("space `{}`", draft.id)));
        }

        let prefix = self.space_prefix(parent)?;
        let step = self.indent_step();
        let mut block = format!("{prefix}space {} {} {{\n", draft.kind.as_str(), draft.id);

        for declaration in Written::space(&draft.labels, &draft.details).declarations() {
            block.push_str(&format!("{prefix}{step}{declaration}\n"));
        }

        block.push_str(&format!("{prefix}}}\n"));

        let (at, text) = self.last_space_in(parent, &block)?;
        let mut source = self.source.clone();
        source.insert_str(at, &text);

        Ok(source)
    }

    /// Change everything but the identifier of the space `draft` names.
    pub fn render_space_update(&self, draft: &SpaceDraft) -> Result<String, RenderError> {
        let space = self.space_for_edit(&draft.id)?;

        let mut replacements = AttributeEdit::new(
            space.span,
            &space.attributes,
            Written::space(&space.labels, &space.details),
            Written::space(&draft.labels, &draft.details),
        )
        .replacements(&self.source, &self.child_prefix(space.span));

        if space.kind != draft.kind {
            replacements.push((space.kind_span, draft.kind.as_str().to_owned()));
        }

        Ok(apply(&self.source, replacements))
    }

    /// Put a space, with everything in it, last in `parent` or at the top
    /// of the building.
    pub fn render_space_move(&self, id: &SpaceId, parent: Option<&SpaceId>) -> Result<String, RenderError> {
        let space = self.space_for_edit(id)?;

        let mut above = parent;
        while let Some(ancestor) = above {
            if ancestor == id {
                return Err(RenderError::SpaceInItself(id.clone()));
            }

            above = self.space_for_edit(ancestor)?.parent.as_ref();
        }

        if space.parent.as_ref() == parent {
            return Ok(self.source.clone());
        }

        relocate(&self.source, space.span, &[], &self.space_prefix(parent)?, |block| self.last_space_in(parent, block))
    }

    /// Delete a space with the spaces in it and their functions. The devices in them stay in the
    /// project, and are in no space then.
    pub fn render_space_remove(&self, id: &SpaceId) -> Result<String, RenderError> {
        let space = self.space_for_edit(id)?;

        let is_inside = |location: &SpaceId| {
            std::iter::successors(self.spaces.get(location), |space| self.spaces.get(space.parent.as_ref()?))
                .any(|above| above.id == *id)
        };
        let mut edits: Vec<_> = self
            .devices
            .values()
            .filter(|device| device.location.as_ref().is_some_and(is_inside))
            .flat_map(|device| self.relocated_device(device, None))
            .collect();
        edits.extend(removals(&self.source, [space.span]));

        Ok(apply(&self.source, edits))
    }

    pub(super) fn space_for_edit(&self, id: &SpaceId) -> Result<&Space, RenderError> {
        self.spaces.get(id).ok_or_else(|| RenderError::UnknownSpace(id.clone()))
    }

    /// The indentation of a space in `parent`.
    fn space_prefix(&self, parent: Option<&SpaceId>) -> Result<String, RenderError> {
        Ok(match parent {
            Some(parent) => self.child_prefix(self.space_for_edit(parent)?.span),
            None => String::new(),
        })
    }

    /// Where `block` goes as the last space in `parent`, and the text to
    /// insert there. At the top of the building that is behind the last
    /// space, and before the topology in a project that has none.
    fn last_space_in(&self, parent: Option<&SpaceId>, block: &str) -> Result<(usize, String), RenderError> {
        if let Some(parent) = parent {
            return Ok(last_child(&self.source, self.space_for_edit(parent)?.span, block));
        }

        let last = self.spaces.values().filter(|space| space.parent.is_none()).map(|space| space.span).max();

        Ok(self.at_the_top(last, block))
    }

    // ========================================================================
    // Labels and locations
    // ========================================================================

    /// Change what a device is called and how it is described.
    pub fn render_device_labels_update(&self, id: &ProjectDeviceId, labels: &Labels) -> Result<String, RenderError> {
        let device = self.devices.get(id).ok_or_else(|| RenderError::UnknownDevice(id.clone()))?;

        let written = |labels| Written::default().labels(labels);

        Ok(AttributeEdit::new(device.span, &device.attributes, written(&device.labels), written(labels))
            .render(&self.source, &self.child_prefix(device.span)))
    }

    /// Change what is to be known when a device is put in, and whether it is
    /// defective.
    pub fn render_device_condition_update(
        &self,
        id: &ProjectDeviceId,
        installation_hints: Option<&str>,
        is_broken: bool,
    ) -> Result<String, RenderError> {
        let device = self.devices.get(id).ok_or_else(|| RenderError::UnknownDevice(id.clone()))?;
        let written = |hints, is_broken| {
            Written::default()
                .text(AttributeKeyword::InstallationHints, hints)
                .switch(AttributeKeyword::Broken, is_broken)
        };
        let current = written(device.details.installation_hints.as_deref(), device.details.is_broken);

        Ok(AttributeEdit::new(device.span, &device.attributes, current, written(installation_hints, is_broken))
            .render(&self.source, &self.child_prefix(device.span)))
    }

    /// The edits that put `device` in the space `location`, or in none.
    fn relocated_device(&self, device: &ProjectDevice, location: Option<&SpaceId>) -> Vec<(SourceSpan, String)> {
        let written = |location| Written::default().location(location);

        AttributeEdit::new(device.span, &device.attributes, written(device.location.as_ref()), written(location))
            .replacements(&self.source, &self.child_prefix(device.span))
    }

    /// Put every device in `devices` in the space `location`, or in none.
    pub fn render_device_location_update(
        &self,
        devices: &[ProjectDeviceId],
        location: Option<&SpaceId>,
    ) -> Result<String, RenderError> {
        if let Some(location) = location {
            self.space_for_edit(location)?;
        }

        let mut replacements = Vec::new();

        // A device named twice would be given two locations.
        for id in devices.iter().collect::<BTreeSet<_>>() {
            let device = self.devices.get(id).ok_or_else(|| RenderError::UnknownDevice(id.clone()))?;

            replacements.extend(self.relocated_device(device, location));
        }

        Ok(apply(&self.source, replacements))
    }

    /// Change what a net is called and how it is described. Memberships,
    /// keys and mutable state name a net by its identifier, which stays.
    pub fn render_net_labels_update(&self, id: &NetId, labels: &Labels) -> Result<String, RenderError> {
        let net = self.nets.get(id).ok_or_else(|| RenderError::UnknownNet(id.clone()))?;

        let written = |labels| Written::default().net_labels(labels);

        Ok(AttributeEdit::new(net.span, &net.attributes, written(&net.labels), written(labels))
            .render(&self.source, &self.child_prefix(net.span)))
    }

    /// Change a net's name only. A net that has a name keeps one.
    pub fn render_net_name_update(&self, id: &NetId, name: &str) -> Result<String, RenderError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(RenderError::EmptyName);
        }

        let net = self.nets.get(id).ok_or_else(|| RenderError::UnknownNet(id.clone()))?;

        self.render_net_labels_update(id, &Labels { name: Some(name.to_owned()), ..net.labels.clone() })
    }

    // ========================================================================
    // Group ranges
    // ========================================================================

    /// What the project says of `range` now, for a change of it. That is
    /// nothing for a range it does not declare.
    pub fn group_range_draft(&self, range: GroupRange) -> GroupRangeDraft {
        let nothing = GroupRangeDraft { range, name: None, description: None, comment: None, unfiltered: false };

        self.group_ranges.get(&range).map_or(nothing, |declared| GroupRangeDraft {
            range,
            name: declared.name.clone(),
            description: declared.description.clone(),
            comment: declared.comment.clone(),
            unfiltered: declared.unfiltered,
        })
    }

    /// Change what the project says of a main or middle group. The addresses in
    /// it are not affected.
    ///
    /// The couplers of the project are loaded with the addresses that they pass
    /// on, so their programming is out of date when `unfiltered` makes a
    /// difference to them.
    pub fn render_group_range_update(&self, draft: &GroupRangeDraft) -> Result<String, RenderError> {
        if draft.name.as_deref().is_some_and(|name| name.trim().is_empty()) {
            return Err(RenderError::EmptyName);
        }

        let current = self.group_range_draft(draft.range);
        if current == *draft {
            return Ok(self.source.clone());
        }

        let (name, body) = (draft.name.as_deref().map(quote), draft.written());
        let Some(existing) = self.group_ranges.get(&draft.range) else {
            return Ok(draft
                .says()
                .map_or_else(|| self.source.clone(), |says| self.with_group_range(draft.range, &says)));
        };
        if draft.says().is_none() {
            let mut source = self.source.clone();
            remove_topology_declaration(&mut source, existing.span);

            return Ok(source);
        }

        let mut replacements = Vec::new();
        let after_range = SourceSpan { start: existing.range_span.end, end: existing.range_span.end };
        match (existing.name_span, name) {
            (Some(span), Some(name)) => replacements.push((span, name)),
            (Some(span), None) => replacements.push((SourceSpan { end: span.end, ..after_range }, String::new())),
            (None, Some(name)) => replacements.push((after_range, format!(" {name}"))),
            (None, None) => {}
        }

        // The braces are there for what is in them, and go with the last of it.
        let head_end = existing.name_span.unwrap_or(existing.range_span).end;
        match existing.body_span {
            Some(body_span) if body.is_empty() => {
                replacements.push((SourceSpan { start: head_end, end: body_span.end }, String::new()));
            }
            Some(_) => replacements.extend(
                AttributeEdit::new(existing.span, &existing.attributes, current.written(), body)
                    .replacements(&self.source, &self.child_prefix(existing.span)),
            ),
            None if body.is_empty() => {}
            None => {
                let behind = SourceSpan { start: head_end, end: head_end };
                replacements.push((behind, format!(" {{ {} }}", body.declarations().join(" "))));
            }
        }

        Ok(apply(&self.source, replacements))
    }

    /// The source with a declaration of `range`, which it has none of. `says`
    /// is what follows the range in it.
    fn with_group_range(&self, range: GroupRange, says: &str) -> String {
        let mut source = self.source.clone();

        // Ranges are kept in the order of their addresses, ahead of the
        // addresses themselves.
        let declaration = format!("group_range {range} {says}\n");
        let before = self.group_ranges.range(..range).next_back().map(|(_, named)| named.span);
        let after = self.group_ranges.range(range..).next().map(|(_, named)| named.span);
        let first_of = |spans: &mut dyn Iterator<Item = SourceSpan>| spans.min_by_key(|span| span.start);
        let first_address = first_of(&mut self.nets.values().map(|net| net.address_decl_span));
        let first_container =
            first_of(&mut self.spaces.values().map(|space| space.span).chain(self.areas.iter().map(|area| area.span)));

        let (at, text) = match (before, after, first_address.or(first_container)) {
            (Some(before), _, _) => {
                let at = line_end(&source, before.end);
                let newline = if source[..at].ends_with('\n') { "" } else { "\n" };
                (at, format!("{newline}{declaration}"))
            }
            (None, Some(after), _) => insert_before_declaration(&source, after, &declaration),
            (None, None, Some(first)) => insert_before_declaration(&source, first, &format!("{declaration}\n")),
            (None, None, None) => {
                append_block(&mut source, &declaration);
                return source;
            }
        };
        source.insert_str(at, &text);

        source
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A house with a building, one device that has a place in it and one
    /// that has none.
    const HOUSE: &str = r#"# the house
ga light = 1/0/1
net light : 1.001 { security automatic } # both ends

space building house {
    name "House"

    # everything at street level
    space floor ground {
        name "Ground floor"
        space room kitchen { name "Küche" }
        space room hall {}
    }
}

area 1 "Ground floor" {
    line 1 main {
        medium tp1

        device switch {
            # the switch by the door
            product package:"sha256:1111111111111111111111111111111111111111111111111111111111111111"
            catalog_item "M-00FA_H-1_P-1_CI-1"
            address 1.1.10
        }

        device relay {
            name "Relay" # in the board
            location kitchen
            product package:"sha256:1111111111111111111111111111111111111111111111111111111111111111"
            catalog_item "M-00FA_H-1_P-1_CI-1"
            address 1.1.20
        }
    }
}
"#;

    fn parsed(source: impl Into<String>) -> AuthoredProject {
        let source = source.into();
        AuthoredProject::parse(source.clone()).unwrap_or_else(|error| panic!("{error}\n{source}"))
    }

    fn space(id: &str) -> SpaceId {
        id.parse().expect("test identifier")
    }

    fn device(id: &str) -> ProjectDeviceId {
        id.parse().expect("test identifier")
    }

    fn named(name: &str) -> Labels {
        Labels { name: Some(name.into()), ..Labels::default() }
    }

    /// The lines `after` has and `before` lacks, and the other way round,
    /// to show that an edit touched nothing else.
    fn changed_lines<'a>(before: &'a str, after: &'a str) -> (Vec<&'a str>, Vec<&'a str>) {
        let missing = |from: &'a str, other: &str| {
            let mut other: Vec<_> = other.lines().collect();
            from.lines()
                .filter(|line| match other.iter().position(|candidate| candidate == line) {
                    Some(at) => {
                        other.remove(at);
                        false
                    }
                    None => true,
                })
                .collect::<Vec<_>>()
        };

        (missing(after, before), missing(before, after))
    }

    #[test]
    fn the_building_lists_its_spaces_in_source_order_with_their_devices() {
        let project = parsed(HOUSE);
        let tree = project.building_tree();

        assert_eq!(tree.len(), 1);
        assert_eq!((tree[0].kind, tree[0].labels.name.as_deref()), (SpaceKind::Building, Some("House")));

        let rooms: Vec<_> = tree[0].spaces[0].spaces.iter().map(|room| (room.id.as_str(), &room.devices[..])).collect();
        assert_eq!(rooms, [("kitchen", &[device("relay")][..]), ("hall", &[][..])]);
        assert_eq!(project.devices_without_location(), [device("switch")]);
        assert_eq!(project.topology_tree()[0].name, "Ground floor");
    }

    #[test]
    fn malformed_spaces_and_ranges_are_rejected_where_they_stand() {
        for (source, message) in [
            ("space cupboard a {}", "unknown kind of space `cupboard`"),
            ("space room a {} space floor b { space room a {} }", "duplicate space identifier `a`"),
            ("space room a { space room a {} }", "duplicate space identifier `a`"),
            ("space room a { name \"x\" name \"y\" }", "only have one `name`"),
            ("group_range 32 \"x\"", "a group range is"),
            ("group_range 1/8 \"x\"", "a group range is"),
            ("group_range 1 \"x\" group_range 1 \"y\"", "declared twice"),
            ("group_range 1 { unfiltered maybe }", "unknown unfiltered value `maybe`"),
        ] {
            let error = AuthoredProject::parse(source).expect_err(source);
            assert!(error.message.contains(message), "{source}: {error}");
        }
    }

    #[test]
    fn a_device_in_an_unknown_space_is_a_warning() {
        let project = parsed(HOUSE.replace("location kitchen", "location attic"));
        let validated = project.validate_download().expect("a place in the building stops no download");

        assert!(validated.diagnostics().iter().any(|diagnostic| diagnostic.message.contains("unknown space `attic`")));
        assert_eq!(project.devices_without_location(), [device("switch"), device("relay")]);
    }

    #[test]
    fn spaces_are_added_at_the_top_inside_another_and_into_an_empty_one() {
        let project = parsed(HOUSE);
        let garden = SpaceDraft {
            id: space("garden"),
            kind: SpaceKind::Ground,
            labels: named("Garden"),
            details: SpaceDetails::default(),
        };

        let top = project.render_space_add(None, &garden).expect("space is added");
        assert!(top.contains("    }\n}\n\nspace ground garden {\n    name \"Garden\"\n}\n\narea 1"), "{top}");
        assert_eq!(parsed(top).building_tree().len(), 2);

        let board = SpaceDraft {
            id: space("board"),
            kind: SpaceKind::DistributionBoard,
            labels: Labels::default(),
            details: SpaceDetails::default(),
        };
        let inside = project.render_space_add(Some(&space("hall")), &board).expect("space is added");
        assert!(
            inside.contains(
                "        space room hall {\n            space distribution_board board {\n            }\n        }\n    }\n"
            ),
            "{inside}"
        );
        assert_eq!(parsed(inside).spaces[&space("board")].parent, Some(space("hall")));

        // A project without a building gets it ahead of its topology, one
        // without anything gets it all the same.
        let bare = parsed("area 1 a {\n}\n").render_space_add(None, &garden).expect("space is added");
        assert_eq!(bare, "space ground garden {\n    name \"Garden\"\n}\n\narea 1 a {\n}\n");
        assert_eq!(
            parsed("").render_space_add(None, &garden).expect("space is added"),
            "space ground garden {\n    name \"Garden\"\n}\n"
        );

        assert!(matches!(
            project.render_space_add(None, &SpaceDraft { id: space("hall"), ..garden.clone() }),
            Err(RenderError::Duplicate(_))
        ));
        assert!(matches!(project.render_space_add(Some(&space("attic")), &garden), Err(RenderError::UnknownSpace(_))));
    }

    #[test]
    fn a_space_changes_its_kind_and_labels_in_place() {
        let project = parsed(HOUSE);
        let draft = SpaceDraft {
            id: space("ground"),
            kind: SpaceKind::BuildingPart,
            labels: Labels {
                description: Some("Street level".into()),
                comment: Some("a\nb".into()),
                ..Labels::default()
            },
            details: SpaceDetails::default(),
        };
        let source = project.render_space_update(&draft).expect("space changes");

        let (added, removed) = changed_lines(HOUSE, &source);
        assert_eq!(added, [
            "    space building_part ground {",
            "        description \"Street level\"",
            "        comment \"a\\nb\"",
        ]);
        assert_eq!(removed, ["    space floor ground {", "        name \"Ground floor\""]);
        assert_eq!(parsed(source).spaces[&space("ground")].labels, draft.labels);
    }

    #[test]
    fn a_space_moves_with_its_contents_but_not_into_itself() {
        let project = parsed(HOUSE);
        let source = project.render_space_move(&space("ground"), None).expect("space moves");

        assert!(
            source.contains(
                "}\n\n# everything at street level\nspace floor ground {\n    name \"Ground floor\"\n    space room kitchen"
            ),
            "{source}"
        );

        let moved = parsed(source);
        assert_eq!(moved.building_tree().len(), 2);
        assert_eq!(moved.spaces[&space("kitchen")].parent, Some(space("ground")));

        // And back again, which restores the indentation it had.
        let back = moved.render_space_move(&space("ground"), Some(&space("house"))).expect("space moves back");
        assert!(back.contains("\n    space floor ground {\n        name \"Ground floor\"\n"), "{back}");
        assert_eq!(parsed(back).spaces[&space("ground")].parent, Some(space("house")));

        for inside in ["ground", "kitchen"] {
            assert!(matches!(
                project.render_space_move(&space("ground"), Some(&space(inside))),
                Err(RenderError::SpaceInItself(_))
            ));
        }
    }

    /// The text of a string that spans lines is not indentation.
    #[test]
    fn a_move_leaves_a_string_over_several_lines_alone() {
        let source = "space building house {\n    space room hall { # 1\" pipe\n        comment \"first\n        second \\\" third\n    fourth\"\n        name \"Hall\"\n    }\n}\n";
        let project = parsed(source);
        let comment = project.spaces[&space("hall")].labels.comment.clone();
        assert!(comment.is_some());

        let moved = parsed(project.render_space_move(&space("hall"), None).expect("space moves"));
        assert_eq!(moved.spaces[&space("hall")].labels.comment, comment);
        assert!(moved.source().contains("\n    name \"Hall\"\n}\n"), "{}", moved.source());
    }

    #[test]
    fn a_space_goes_with_the_spaces_in_it_and_leaves_the_devices() {
        let project = parsed(HOUSE);

        let source = project.render_space_remove(&space("hall")).expect("the hall is there");
        assert_eq!(changed_lines(HOUSE, &source), (vec![], vec!["        space room hall {}"]));

        let after = parsed(project.render_space_remove(&space("ground")).expect("the floor is there"));
        assert_eq!(after.spaces.len(), 1);
        assert_eq!(after.devices_without_location(), [device("switch"), device("relay")]);
        assert_eq!(after.devices.len(), 2);

        assert!(matches!(project.render_space_remove(&space("attic")), Err(RenderError::UnknownSpace(_))));
    }

    #[test]
    fn devices_are_placed_moved_and_taken_out_together() {
        let project = parsed(HOUSE);
        let both = [device("switch"), device("relay"), device("switch")];

        let placed = project.render_device_location_update(&both, Some(&space("hall"))).expect("devices are placed");
        assert_eq!(
            changed_lines(HOUSE, &placed),
            (vec!["            location hall"; 2], vec!["            location kitchen"])
        );
        assert!(placed.contains("device switch {\n            location hall\n            # the switch by the door\n"));

        let placed = parsed(placed);
        assert!(placed.devices_without_location().is_empty());

        let out = placed.render_device_location_update(&both, None).expect("devices are taken out");
        assert!(!out.contains("location"));
        assert_eq!(parsed(out).devices_without_location().len(), 2);

        assert!(matches!(
            project.render_device_location_update(&both, Some(&space("attic"))),
            Err(RenderError::UnknownSpace(_))
        ));
    }

    #[test]
    fn device_labels_keep_their_order_and_the_comments_beside_them() {
        let project = parsed(HOUSE);
        let labels = Labels {
            name: Some("Relay \"A\"".into()),
            description: Some("Lights".into()),
            comment: Some("Checked".into()),
            ..Labels::default()
        };
        let source = project.render_device_labels_update(&device("relay"), &labels).expect("labels change");

        assert!(
            source.contains(concat!(
                "            name \"Relay \\\"A\\\"\" # in the board\n",
                "            description \"Lights\"\n",
                "            comment \"Checked\"\n",
                "            location kitchen\n",
            )),
            "{source}"
        );
        assert_eq!(parsed(source).devices[&device("relay")].labels, labels);

        // A blank label is none.
        let blank = project.render_device_labels_update(&device("relay"), &named("  ")).expect("labels change");
        assert_eq!(parsed(blank).devices[&device("relay")].labels, Labels::default());
    }

    #[test]
    fn labels_on_one_line_stay_on_it() {
        let project = parsed(HOUSE);
        let light = NetId::new("light").expect("test identifier");
        let labels = Labels { description: Some("Ceiling".into()), ..named("Light") };
        let source = project.render_net_labels_update(&light, &labels).expect("labels change");

        assert!(
            source.contains(
                "net light : 1.001 { name \"Light\" description \"Ceiling\" security automatic } # both ends\n"
            ),
            "{source}"
        );

        let project = parsed(source);
        let source = project
            .render_net_labels_update(&light, &Labels { comment: Some("x".into()), ..Labels::default() })
            .expect("labels change");
        assert_eq!(parsed(source).nets[&light].labels.comment.as_deref(), Some("x"));
    }

    fn rename(project: &AuthoredProject, range: GroupRange, name: Option<&str>) -> Result<String, RenderError> {
        let draft = GroupRangeDraft { name: name.map(Into::into), ..project.group_range_draft(range) };
        project.render_group_range_update(&draft)
    }

    fn filter(project: &AuthoredProject, range: GroupRange, unfiltered: bool) -> String {
        let draft = GroupRangeDraft { unfiltered, ..project.group_range_draft(range) };
        project.render_group_range_update(&draft).expect("nothing is wrong with it")
    }

    #[test]
    fn group_ranges_are_named_in_order_and_unnamed_again() {
        let range = |main, middle| GroupRange::new(main, middle).expect("a valid range");
        let mut project = parsed(HOUSE);

        for (range, name) in [(range(1, Some(2)), "Upstairs"), (range(1, None), "Light"), (range(3, None), "Heating")] {
            project = parsed(rename(&project, range, Some(name)).expect("range is named"));
        }

        let named =
            "group_range 1 \"Light\"\ngroup_range 1/2 \"Upstairs\"\ngroup_range 3 \"Heating\"\n\n# the house\nga light";
        assert!(project.source().starts_with(named), "{}", project.source());

        project = parsed(rename(&project, range(1, None), Some("Lamps")).expect("range is renamed"));
        assert_eq!(project.group_ranges[&range(1, None)].name.as_deref(), Some("Lamps"));

        for range in [range(1, Some(2)), range(1, None), range(3, None)] {
            project = parsed(rename(&project, range, None).expect("name goes"));
        }
        assert!(project.group_ranges.is_empty());

        assert!(matches!(rename(&project, range(1, None), Some(" ")), Err(RenderError::EmptyName)));
    }

    #[test]
    fn a_group_range_is_unfiltered_with_and_without_a_name() {
        let lights = GroupRange::new(1, None).expect("a valid range");
        let unfiltered = |project: &AuthoredProject, on| parsed(filter(project, lights, on));
        let named =
            |project: &AuthoredProject, name| parsed(rename(project, lights, name).expect("a name can come and go"));
        let starts = |project: &AuthoredProject, head: &str| {
            let expected = format!("{head}# the house\nga light");
            assert!(project.source().starts_with(&expected), "{}", project.source());
        };
        let house = parsed(HOUSE);

        // Off is what it is without a word.
        assert_eq!(filter(&house, lights, false), HOUSE);

        let without_name = unfiltered(&house, true);
        starts(&without_name, "group_range 1 { unfiltered true }\n\n");
        starts(&unfiltered(&without_name, false), "\n");

        let both = named(&without_name, Some("Lights"));
        starts(&both, "group_range 1 \"Lights\" { unfiltered true }\n\n");
        starts(&named(&both, Some("Lamps")), "group_range 1 \"Lamps\" { unfiltered true }\n\n");
        starts(&named(&both, None), "group_range 1 { unfiltered true }\n\n");

        let only_name = unfiltered(&both, false);
        starts(&only_name, "group_range 1 \"Lights\"\n\n");
        assert_eq!(unfiltered(&only_name, true).source(), both.source());

        // One that says `false` keeps its braces.
        let off = parsed(both.source().replace("unfiltered true", "unfiltered false"));
        assert!(!off.is_range_unfiltered(lights));
        assert_eq!(unfiltered(&off, true).source(), both.source());
    }
}
