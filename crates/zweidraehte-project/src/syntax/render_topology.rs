//! Topology edits on an authored project: areas, lines and sub-segments,
//! and moving or removing a device.
//!
//! Like the device renderers beside them, these return new source and write
//! nothing. Every edit touches only the declarations it is about: a rename
//! replaces the name token, a header change the header, a move cuts the
//! device's declaration out (comments inside it included) and pastes it
//! into its new container with the indentation found there. The caller
//! reparses the result and validates it, so that what a change means for
//! the rest of the project (a device whose product does not fit its new
//! medium, a net that now crosses a coupler) is reported where the
//! project's other rules are.
//!
//! A container is deleted only when no device is in it. Moving or deleting
//! a device is a decision about that device and is made one device at a
//! time; deleting its keys and programming record is the store's business,
//! not the source's.

use std::collections::BTreeSet;

use zweidraehte_proto::address::IndividualAddress;

use super::render::{
    DeviceKeyword, ProjectDeviceDraft, RenderError, append_block, appended, declaration_indent, header_declarations,
    quote, removal_span, render_declaration, validate_domain, validate_draft,
};
use super::render_net::added_nets;
use super::{AuthoredArea, AuthoredLine, AuthoredProject, AuthoredSegment};
use crate::{DomainAddress, IpLineConfiguration, Medium, ProjectDevice, ProjectDeviceId, SegmentRef, SourceSpan};

/// What a line is to be: its number in its area, its name, and its header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineDraft {
    pub number: u8,
    pub name: String,
    pub medium: Medium,
    pub domain: Option<DomainAddress>,
    /// The KNX/IP line values; required on a KNX/IP line, refused elsewhere.
    pub ip: Option<IpLineConfiguration>,
}

/// What a sub-segment is to be: its number on its line, its name, and its
/// header. A sub-segment is never KNX/IP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentDraft {
    pub number: u8,
    pub name: String,
    pub medium: Medium,
    pub domain: Option<DomainAddress>,
}

impl LineDraft {
    pub(super) fn validate(&self) -> Result<(), RenderError> {
        if self.number > 15 {
            return Err(RenderError::InvalidNumber);
        }

        validate_name(&self.name)?;
        validate_domain(self.medium, self.domain)?;

        match (self.medium, self.ip) {
            (Medium::Ip, Some(_)) => Ok(()),
            (medium, _) => {
                if medium == Medium::Ip || self.ip.is_some() {
                    Err(RenderError::InvalidIpLine { medium })
                } else {
                    Ok(())
                }
            }
        }
    }

    pub(super) fn header(&self) -> Vec<String> {
        header_declarations(self.medium, self.domain, self.ip)
    }
}

impl SegmentDraft {
    pub(super) fn validate(&self) -> Result<(), RenderError> {
        if self.number == 0 {
            return Err(RenderError::InvalidNumber);
        }

        validate_name(&self.name)?;

        if self.medium == Medium::Ip {
            return Err(RenderError::InvalidIpLine { medium: Medium::Ip });
        }

        validate_domain(self.medium, self.domain)
    }

    pub(super) fn header(&self) -> Vec<String> {
        header_declarations(self.medium, self.domain, None)
    }
}

fn validate_name(name: &str) -> Result<(), RenderError> {
    if name.trim().is_empty() { Err(RenderError::EmptyName) } else { Ok(()) }
}

/// The name of an area, line or segment as it is written: bare where it is
/// an identifier, quoted otherwise.
pub(super) fn container_name(name: &str) -> String {
    if ProjectDeviceId::new(name).is_ok() { name.to_owned() } else { quote(name) }
}

impl AuthoredProject {
    // ========================================================================
    // Areas
    // ========================================================================

    /// Add an empty area, after the areas with lower numbers.
    pub fn render_area_add(&self, number: u8, name: &str) -> Result<String, RenderError> {
        if number > 15 {
            return Err(RenderError::InvalidNumber);
        }

        validate_name(name)?;

        if self.areas.iter().any(|area| area.number == number) {
            return Err(RenderError::Duplicate(format!("area {number}")));
        }

        let mut source = self.source.clone();
        let block = format!("area {number} {} {{\n}}\n", container_name(name));
        let before = self.areas.iter().filter(|area| area.number < number).max_by_key(|area| area.span.end);

        match (before, self.areas.first()) {
            (Some(before), _) => {
                let at = line_end(&source, before.span.end);
                source.insert_str(at, &format!("\n{block}"));
            }
            (None, Some(first)) => {
                let at = line_start(&source, first.span.start);
                source.insert_str(at, &format!("{block}\n"));
            }
            (None, None) => append_block(&mut source, &block),
        }

        Ok(source)
    }

    /// Rename an area, or renumber it where no device is in it (its
    /// devices' addresses carry the number).
    pub fn render_area_update(&self, number: u8, new_number: u8, name: &str) -> Result<String, RenderError> {
        let area = self.unique_area_for_edit(number)?;

        if new_number > 15 {
            return Err(RenderError::InvalidNumber);
        }

        validate_name(name)?;

        let mut replacements = vec![(area.label.name_span, container_name(name))];

        if new_number != number {
            if self.areas.iter().any(|other| other.number == new_number) {
                return Err(RenderError::Duplicate(format!("area {new_number}")));
            }

            if self.devices.values().any(|device| device.place.is_some_and(|at| at.area == number)) {
                return Err(RenderError::NotEmpty(format!("area {number}")));
            }

            replacements.push((area.label.number_span, new_number.to_string()));
        }

        Ok(apply(&self.source, replacements))
    }

    /// Give an area another number, and every address in it the one that goes
    /// with that; see [`Self::render_line_renumber`].
    pub fn render_area_renumber(&self, number: u8, new_number: u8) -> Result<String, RenderError> {
        let area = self.unique_area_for_edit(number)?;
        if new_number > 15 {
            return Err(RenderError::InvalidNumber);
        }
        if new_number != number && self.areas.iter().any(|other| other.number == new_number) {
            return Err(RenderError::Duplicate(format!("area {new_number}")));
        }

        let mut replacements = self.renumbered_addresses(|address| {
            (address.area() == number).then(|| IndividualAddress::new(new_number, address.line(), address.device()))
        })?;
        replacements.push((area.label.number_span, new_number.to_string()));

        Ok(apply(&self.source, replacements))
    }

    /// Delete an area with no device in it, together with its empty lines.
    pub fn render_area_remove(&self, number: u8) -> Result<String, RenderError> {
        let area = self.unique_area_for_edit(number)?;
        if self.devices.values().any(|device| device.place.is_some_and(|at| at.area == number)) {
            return Err(RenderError::NotEmpty(format!("area {number}")));
        }

        let mut source = self.source.clone();
        remove_topology_declaration(&mut source, area.span);

        Ok(source)
    }

    // ========================================================================
    // Lines
    // ========================================================================

    /// Add an empty line to `area`, after its lines with lower numbers.
    pub fn render_line_add(&self, area: u8, draft: &LineDraft) -> Result<String, RenderError> {
        draft.validate()?;

        let authored = self.unique_area_for_edit(area)?;
        if authored.lines.iter().any(|line| line.number == draft.number) {
            return Err(RenderError::Duplicate(format!("line {area}.{}", draft.number)));
        }

        let prefix = self.child_prefix(authored.span);
        let step = self.indent_step();
        let mut block = format!("{prefix}line {} {} {{\n", draft.number, container_name(&draft.name));

        for declaration in draft.header() {
            block.push_str(&format!("{prefix}{step}{declaration}\n"));
        }

        block.push_str(&format!("{prefix}}}\n"));

        let mut source = self.source.clone();
        let before = authored.lines.iter().filter(|line| line.number < draft.number).max_by_key(|line| line.span.end);
        let after = authored.lines.iter().filter(|line| line.number > draft.number).min_by_key(|line| line.span.start);

        match (before, after) {
            (Some(before), _) if starts_own_line(&source, before.span) => {
                source.insert_str(line_end(&source, before.span.end), &block);
            }
            (None, Some(after)) if starts_own_line(&source, after.span) => {
                source.insert_str(line_start(&source, after.span.start), &block);
            }
            _ => {
                let (at, text) = last_child(&source, authored.span, &block);
                source.insert_str(at, &text);
            }
        }

        Ok(source)
    }

    /// Change a line's name, header, or number. A line is renumbered only
    /// where no device is on it, as its devices' addresses carry the
    /// number. Whether its devices fit a changed medium or domain the
    /// caller checks on the reparsed result.
    pub fn render_line_update(&self, area: u8, line: u8, draft: &LineDraft) -> Result<String, RenderError> {
        draft.validate()?;

        let (authored_area, authored) = self.unique_line_for_edit(area, line)?;
        let mut replacements = vec![
            (authored.label.name_span, container_name(&draft.name)),
            (authored.header_span, self.header_text(authored.header_span, &draft.header())),
        ];

        if draft.number != line {
            if authored_area.lines.iter().any(|other| other.number == draft.number) {
                return Err(RenderError::Duplicate(format!("line {area}.{}", draft.number)));
            }

            if self.devices.values().any(|device| device.is_on_line(area, line)) {
                return Err(RenderError::NotEmpty(format!("line {area}.{line}")));
            }

            replacements.push((authored.label.number_span, draft.number.to_string()));
        }

        Ok(apply(&self.source, replacements))
    }

    /// Give a line another number, and every address on it the one that goes
    /// with that: those of the devices and the additional ones of KNX/IP
    /// devices.
    ///
    /// The address of an external sender stays. Its device is not programmed
    /// from this project, so nothing here can change it.
    pub fn render_line_renumber(&self, area: u8, line: u8, new_number: u8) -> Result<String, RenderError> {
        let (authored_area, authored) = self.unique_line_for_edit(area, line)?;
        if new_number > 15 {
            return Err(RenderError::InvalidNumber);
        }
        if new_number != line && authored_area.lines.iter().any(|other| other.number == new_number) {
            return Err(RenderError::Duplicate(format!("line {area}.{new_number}")));
        }

        let mut replacements = self.renumbered_addresses(|address| {
            ((address.area(), address.line()) == (area, line))
                .then(|| IndividualAddress::new(area, new_number, address.device()))
        })?;
        replacements.push((authored.label.number_span, new_number.to_string()));

        Ok(apply(&self.source, replacements))
    }

    /// Delete a line with no device on it.
    pub fn render_line_remove(&self, area: u8, line: u8) -> Result<String, RenderError> {
        let (_, authored) = self.unique_line_for_edit(area, line)?;

        if self.devices.values().any(|device| device.is_on_line(area, line)) {
            return Err(RenderError::NotEmpty(format!("line {area}.{line}")));
        }

        let mut source = self.source.clone();
        remove_topology_declaration(&mut source, authored.span);

        Ok(source)
    }

    // ========================================================================
    // Sub-segments
    // ========================================================================

    /// Add a sub-segment to a line, with `coupler` as its segment coupler.
    /// The coupler is on the segment: its medium and domain are the
    /// segment's, and its address is on the line.
    pub fn render_segment_add(
        &self,
        area: u8,
        line: u8,
        draft: &SegmentDraft,
        coupler: &ProjectDeviceDraft,
    ) -> Result<String, RenderError> {
        draft.validate()?;

        let (_, authored) = self.unique_line_for_edit(area, line)?;
        if authored.segments.iter().any(|segment| segment.number == draft.number) {
            return Err(RenderError::Duplicate(format!("segment {} of line {area}.{line}", draft.number)));
        }

        if self.devices.contains_key(&coupler.id) {
            return Err(RenderError::DuplicateDevice(coupler.id.clone()));
        }

        if coupler.place != Some(SegmentRef { area, line, segment: draft.number }) {
            return Err(RenderError::TopologyMove { device: coupler.id.clone() });
        }

        if let Some(address) = coupler.address {
            self.ensure_address_free(address, None)?;
        }

        if let Some(requested) = coupler.medium.filter(|medium| *medium != draft.medium) {
            return Err(RenderError::MediumConflict { area, line, existing: draft.medium, requested });
        }

        if coupler.domain != draft.domain {
            return Err(RenderError::DomainConflict { area, line, existing: draft.domain, requested: coupler.domain });
        }

        validate_draft(self, coupler)?;

        let prefix = self.child_prefix(authored.span);
        let step = self.indent_step();
        let mut block = format!("{prefix}segment {} {} {{\n", draft.number, container_name(&draft.name));

        for declaration in draft.header() {
            block.push_str(&format!("{prefix}{step}{declaration}\n"));
        }

        block.push_str(&render_declaration(coupler, &format!("{prefix}{step}"), DeviceKeyword::Coupler));
        block.push_str(&format!("{prefix}}}\n"));

        let (at, text) = last_child(&self.source, authored.span, &block);
        let mut replacements = added_nets(self, coupler.nets.values());
        replacements.push((SourceSpan { start: at, end: at }, text));

        Ok(apply(&self.source, replacements))
    }

    /// Change a sub-segment's name, header, or number. Devices carry no
    /// segment number, so a segment is renumbered whatever is on it.
    pub fn render_segment_update(
        &self,
        area: u8,
        line: u8,
        segment: u8,
        draft: &SegmentDraft,
    ) -> Result<String, RenderError> {
        draft.validate()?;

        let (authored_line, authored) = self.segment_for_edit(area, line, segment)?;
        if draft.number != segment && authored_line.segments.iter().any(|other| other.number == draft.number) {
            return Err(RenderError::Duplicate(format!("segment {} of line {area}.{line}", draft.number)));
        }

        let replacements = vec![
            (authored.label.number_span, draft.number.to_string()),
            (authored.label.name_span, container_name(&draft.name)),
            (authored.header_span, self.header_text(authored.header_span, &draft.header())),
        ];

        Ok(apply(&self.source, replacements))
    }

    /// Delete a sub-segment and its coupler, where no other device is on
    /// it.
    pub fn render_segment_remove(&self, area: u8, line: u8, segment: u8) -> Result<String, RenderError> {
        let (_, authored) = self.segment_for_edit(area, line, segment)?;

        let others = self
            .devices
            .values()
            .any(|device| device.place == Some(SegmentRef { area, line, segment }) && device.id != authored.coupler);
        if others {
            return Err(RenderError::NotEmpty(format!("segment {segment} of line {area}.{line}")));
        }

        let mut source = self.source.clone();
        remove_topology_declaration(&mut source, authored.span);

        Ok(source)
    }

    // ========================================================================
    // Devices
    // ========================================================================

    /// Put a device on the segment `place`, with the address `address` of its
    /// line. Without a place it is on no line, and then has no address.
    ///
    /// Within its container only the address changes. Into another
    /// container the declaration moves as written, the comments inside it
    /// and directly above it included, re-indented to its new place; the
    /// blank line that set it apart stays behind only where it still
    /// separates two declarations. A segment's coupler does not
    /// move (it is the segment's), and a device moves to address zero of a
    /// line only with a `routing` policy, as a coupler, and away from it
    /// only without one.
    pub fn render_device_move(
        &self,
        id: &ProjectDeviceId,
        place: Option<SegmentRef>,
        address: Option<IndividualAddress>,
    ) -> Result<String, RenderError> {
        let device = self.devices.get(id).ok_or_else(|| RenderError::UnknownDevice(id.clone()))?;
        let changes: Vec<_> = self.address_change(device, address).into_iter().collect();

        if let Some(address) = address {
            self.ensure_address_free(address, Some(id))?;
            if place.is_none_or(|at| (address.area(), address.line()) != (at.area, at.line)) {
                return Err(RenderError::AddressOutsideLine { address });
            }

            let couples_line = address.device() == 0 && place.is_some_and(|at| at.is_main());
            match device.routing {
                None if couples_line => return Err(RenderError::MissingRouting { address }),
                Some(_) if !couples_line => return Err(RenderError::UnexpectedRouting { address }),
                _ => {}
            }
        }

        if device.place == place {
            return Ok(apply(&self.source, changes));
        }
        if self.segment_coupler_of(id).is_some() {
            return Err(RenderError::CouplerOfSegment(id.clone()));
        }

        let Some(at) = place else {
            if !device.additional_address_spans.is_empty() {
                return Err(RenderError::AdditionalAddresses(id.clone()));
            }

            return relocate(&self.source, device.span, &changes, "", |block| Ok(appended(&self.source, block)));
        };
        let container = match at.is_main() {
            true => self.unique_line_for_edit(at.area, at.line)?.1.span,
            false => self.segment_for_edit(at.area, at.line, at.segment)?.1.span,
        };

        relocate(&self.source, device.span, &changes, &self.child_prefix(container), |block| {
            Ok(last_child(&self.source, container, block))
        })
    }

    /// The edit that gives `device` the address, or takes it away.
    fn address_change(
        &self,
        device: &ProjectDevice,
        address: Option<IndividualAddress>,
    ) -> Option<(SourceSpan, String)> {
        match (device.address_decl_span, address) {
            (Some(span), Some(address)) => Some((span, format!("address {address}"))),
            (Some(span), None) => Some((removal_span(&self.source, span), String::new())),
            (None, Some(address)) => {
                let at = device.catalog_item_decl_span;
                // On a line of its own where the declaration above has one.
                let separator = declaration_indent(&self.source, at)
                    .map_or_else(|| " ".to_owned(), |(_, prefix)| format!("\n{prefix}"));
                let behind = SourceSpan { start: at.end, end: at.end };

                Some((behind, format!("{separator}address {address}")))
            }
            (None, None) => None,
        }
    }

    /// Delete a device's declaration and the comments directly above it.
    /// A segment's coupler goes with its segment only.
    pub fn render_device_remove(&self, id: &ProjectDeviceId) -> Result<String, RenderError> {
        let device = self.devices.get(id).ok_or_else(|| RenderError::UnknownDevice(id.clone()))?;

        if self.segment_coupler_of(id).is_some() {
            return Err(RenderError::CouplerOfSegment(id.clone()));
        }

        let mut source = self.source.clone();
        remove_topology_declaration(&mut source, device.span);

        Ok(source)
    }

    // ========================================================================
    // Lookups and layout
    // ========================================================================

    pub(super) fn unique_area_for_edit(&self, number: u8) -> Result<&AuthoredArea, RenderError> {
        let mut areas = self.areas.iter().filter(|area| area.number == number);
        let area = areas.next().ok_or(RenderError::UnknownArea(number))?;

        if areas.next().is_some() {
            return Err(RenderError::AmbiguousTopology { area: number, line: 0 });
        }

        Ok(area)
    }

    pub(super) fn unique_line_for_edit(
        &self,
        area: u8,
        line: u8,
    ) -> Result<(&AuthoredArea, &AuthoredLine), RenderError> {
        let authored_area = self.unique_area_for_edit(area)?;
        let mut lines = authored_area.lines.iter().filter(|candidate| candidate.number == line);
        let authored = lines.next().ok_or(RenderError::UnknownLine { area, line })?;

        if lines.next().is_some() {
            return Err(RenderError::AmbiguousTopology { area, line });
        }

        Ok((authored_area, authored))
    }

    pub(super) fn segment_for_edit(
        &self,
        area: u8,
        line: u8,
        segment: u8,
    ) -> Result<(&AuthoredLine, &AuthoredSegment), RenderError> {
        let (_, authored_line) = self.unique_line_for_edit(area, line)?;
        let authored = authored_line
            .segments
            .iter()
            .find(|candidate| candidate.number == segment)
            .ok_or(RenderError::UnknownSegment { area, line, segment })?;

        Ok((authored_line, authored))
    }

    fn segment_coupler_of(&self, id: &ProjectDeviceId) -> Option<&AuthoredSegment> {
        self.areas
            .iter()
            .flat_map(|area| area.lines.iter())
            .flat_map(|line| line.segments.iter())
            .find(|segment| &segment.coupler == id)
    }

    /// Refuse an address another device or a declared external sender has.
    fn ensure_address_free(
        &self,
        address: IndividualAddress,
        except: Option<&ProjectDeviceId>,
    ) -> Result<(), RenderError> {
        let device = self
            .devices
            .values()
            .any(|device: &ProjectDevice| device.address == Some(address) && Some(&device.id) != except);

        let sender = self.external_senders.values().any(|sender| sender.address == address);
        if device || sender {
            return Err(RenderError::AddressInUse(address));
        }

        Ok(())
    }

    /// The replacements that give each address of a device the one that
    /// `renumber` makes of it; `None` leaves it. Refused where an address
    /// that stays has one of the new ones.
    fn renumbered_addresses(
        &self,
        renumber: impl Fn(IndividualAddress) -> Option<IndividualAddress>,
    ) -> Result<Vec<(SourceSpan, String)>, RenderError> {
        let mut replacements = Vec::new();
        let mut new = BTreeSet::new();
        let mut staying: BTreeSet<_> = self.external_senders.values().map(|sender| sender.address.0).collect();

        for device in self.devices.values() {
            let additional = device.ip.iter().flat_map(|ip| &ip.additional_individual_addresses);
            let additional =
                additional.zip(&device.additional_address_spans).map(|(address, span)| (*address, *span, ""));

            let own = device.address.zip(device.address_decl_span).map(|(address, span)| (address, span, "address "));

            for (address, span, keyword) in additional.chain(own) {
                match renumber(address) {
                    Some(address) => {
                        new.insert(address.0);
                        replacements.push((span, format!("{keyword}{address}")));
                    }
                    None => _ = staying.insert(address.0),
                }
            }
        }

        match new.intersection(&staying).next() {
            Some(taken) => Err(RenderError::AddressInUse(IndividualAddress(*taken))),
            None => Ok(replacements),
        }
    }

    /// One indentation step: the difference between the first line's and
    /// its area's indentation, four spaces where the source shows none.
    pub(super) fn indent_step(&self) -> String {
        self.areas
            .iter()
            .find_map(|area| {
                let line = area.lines.first()?;
                let (_, area_indent) = declaration_indent(&self.source, area.span)?;
                let (_, line_indent) = declaration_indent(&self.source, line.span)?;
                line_indent.strip_prefix(area_indent).filter(|step| !step.is_empty()).map(str::to_owned)
            })
            .unwrap_or_else(|| "    ".to_owned())
    }

    /// The indentation of a declaration inside the container at `span`: the
    /// container's own indentation and one step.
    pub(super) fn child_prefix(&self, span: SourceSpan) -> String {
        let own = declaration_indent(&self.source, span).map_or("", |(_, prefix)| prefix);
        format!("{own}{}", self.indent_step())
    }

    /// A header's declarations, laid out as the header at `span` is: one
    /// per line at its indentation where it starts on its own line,
    /// separated by spaces where it shares a line.
    fn header_text(&self, span: SourceSpan, declarations: &[String]) -> String {
        match declaration_indent(&self.source, span) {
            Some((_, prefix)) => declarations.join(&format!("\n{prefix}")),
            None => declarations.join(" "),
        }
    }
}

/// Apply replacements from the end of the source towards its start, so
/// earlier spans stay valid.
///
/// An empty span inserts. Texts inserted at one place keep the order they
/// were given in, and stand before a replacement that starts there.
pub(super) fn apply(source: &str, mut replacements: Vec<(SourceSpan, String)>) -> String {
    replacements.reverse();
    replacements.sort_by_key(|(span, _)| std::cmp::Reverse((span.start, span.end)));

    let mut source = source.to_owned();

    for (span, replacement) in replacements {
        source.replace_range(span.start..span.end, &replacement);
    }

    source
}

/// Whether the declaration at `span` starts on a line of its own.
fn starts_own_line(source: &str, span: SourceSpan) -> bool {
    declaration_indent(source, span).is_some()
}

pub(super) fn line_start(source: &str, at: usize) -> usize {
    source[..at].rfind('\n').map_or(0, |newline| newline + 1)
}

/// The start of the line after the one `at` is on.
pub(super) fn line_end(source: &str, at: usize) -> usize {
    source[at..].find('\n').map_or(source.len(), |offset| at + offset + 1)
}

/// The declaration at `span` together with the comment lines directly
/// above it, which describe it: from the first such comment (after its
/// indentation) to the end of the declaration. A blank line ends the
/// comments, and a declaration that shares its line owns none.
pub(super) fn with_leading_comments(source: &str, span: SourceSpan) -> SourceSpan {
    if !starts_own_line(source, span) {
        return span;
    }

    let mut start = span.start;
    let mut line = line_start(source, span.start);

    while line > 0 {
        let previous = line_start(source, line - 1);
        let text = &source[previous..line - 1];
        let comment = text.trim_start();

        if !(comment.starts_with('#') || comment.starts_with("//")) {
            break;
        }

        start = previous + (text.len() - comment.len());
        line = previous;
    }

    SourceSpan { start, end: span.end }
}

/// Cut the declaration at `span` out, with the comments that describe it,
/// and paste it where `place` says for its text. `changes` are made in it on
/// the way, and it is indented anew with `prefix`.
pub(super) fn relocate(
    source: &str,
    span: SourceSpan,
    changes: &[(SourceSpan, String)],
    prefix: &str,
    place: impl FnOnce(&str) -> Result<(usize, String), RenderError>,
) -> Result<String, RenderError> {
    let moved = with_leading_comments(source, span);
    let within = |span: SourceSpan| SourceSpan { start: span.start - moved.start, end: span.end - moved.start };
    let changes = changes.iter().map(|(span, text)| (within(*span), text.clone())).collect();
    let declaration = apply(&source[moved.start..moved.end], changes);

    let old_prefix = declaration_indent(source, span).map_or("", |(_, prefix)| prefix);
    let (insert_at, inserted) = place(&reindent(&declaration, old_prefix, prefix))?;
    let mut source = source.to_owned();

    // Edit the later place first, so the earlier one's offsets stay valid.
    // The removal takes the comments and a blank line above the
    // declaration, all of which lie after a container that ends before it.
    if insert_at >= moved.end {
        source.insert_str(insert_at, &inserted);
        remove_topology_declaration(&mut source, span);
    } else {
        remove_topology_declaration(&mut source, span);
        source.insert_str(insert_at, &inserted);
    }

    Ok(source)
}

/// `declaration` as whole lines, each with `old` at its start replaced by
/// `new`. The first line has lost its indentation already. A line that
/// begins inside a quoted string is part of the string and stays as it is.
fn reindent(declaration: &str, old: &str, new: &str) -> String {
    let mut output = String::new();
    let mut in_string = false;

    for (index, text) in declaration.split_inclusive('\n').enumerate() {
        match text.strip_prefix(old) {
            _ if in_string => output.push_str(text),
            _ if index == 0 => output.push_str(&format!("{new}{text}")),
            Some(rest) if !text.trim().is_empty() => output.push_str(&format!("{new}{rest}")),
            _ => output.push_str(text),
        }

        // Follow the strings of the line. A quote in a comment opens none,
        // and an escaped one closes none.
        let mut characters = text.chars().peekable();
        while let Some(character) = characters.next() {
            match character {
                '\\' if in_string => drop(characters.next()),
                '"' => in_string = !in_string,
                '#' if !in_string => break,
                '/' if !in_string && characters.peek() == Some(&'/') => break,
                _ => {}
            }
        }
    }

    output.push('\n');
    output
}

/// Where the whole lines `block` go to stand before the declaration at
/// `span` and the comments that describe it, and the text to insert there.
pub(super) fn insert_before_declaration(source: &str, span: SourceSpan, block: &str) -> (usize, String) {
    if starts_own_line(source, span) {
        (line_start(source, with_leading_comments(source, span).start), block.to_owned())
    } else {
        (span.start, format!("\n{block}"))
    }
}

/// Delete a topology declaration with the comments that describe it, as
/// [`removal_spans`] says.
pub(super) fn remove_topology_declaration(source: &mut String, span: SourceSpan) {
    *source = apply(source, removals(source, [span]));
}

/// The edits that delete `declarations`, for [`apply`].
pub(super) fn removals(source: &str, declarations: impl IntoIterator<Item = SourceSpan>) -> Vec<(SourceSpan, String)> {
    removal_spans(source, declarations).into_iter().map(|span| (span, String::new())).collect()
}

/// What goes when `declarations` are deleted: the comments that describe
/// them, and the blank line that separated them from what came before where
/// nothing follows to separate: a blank line or the container's closing
/// brace. A declaration's own lines are all it leaves behind.
///
/// Neighbours go as one, or the blank lines around them would both stay.
fn removal_spans(source: &str, declarations: impl IntoIterator<Item = SourceSpan>) -> Vec<SourceSpan> {
    let mut spans: Vec<SourceSpan> =
        declarations.into_iter().map(|span| removal_span(source, with_leading_comments(source, span))).collect();
    spans.sort_by_key(|span| (span.start, span.end));

    let mut merged: Vec<SourceSpan> = Vec::new();
    for span in spans {
        match merged.last_mut() {
            Some(last) if span.start <= last.end => last.end = last.end.max(span.end),
            _ => merged.push(span),
        }
    }

    for span in &mut merged {
        let whole_lines = line_start(source, span.start) == span.start
            && (span.end == source.len() || source[..span.end].ends_with('\n'));
        if !whole_lines || span.start == 0 {
            continue;
        }

        let previous = line_start(source, span.start - 1);
        let following = source[span.end..line_end(source, span.end)].trim();
        let separated = following.is_empty() || following.starts_with('}');

        if separated && source[previous..span.start].trim().is_empty() {
            span.start = previous;
        }
    }

    merged
}

/// Where `block` (whole, indented lines) goes as the last child of the
/// container at `span`, and the text to insert there: before the closing
/// brace's line where the brace stands alone, else before the brace on
/// lines of its own.
pub(super) fn last_child(source: &str, span: SourceSpan, block: &str) -> (usize, String) {
    let closing = span.end - 1;
    let start = line_start(source, closing);

    if start > span.start && source[start..closing].trim().is_empty() {
        (start, block.to_owned())
    } else {
        let indent = declaration_indent(source, span).map_or("", |(_, prefix)| prefix);
        (closing, format!("\n{block}{indent}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{IpLineConfiguration, ProjectInstallationId};

    /// A bench with comments and uneven spacing: area 1 with an IP main
    /// line, a TP line holding a switch and an RF sub-segment, and an
    /// empty line.
    const BENCH: &str = r#"language "en-US"

area 1 bench {
    # the backbone of the bench
    line 0 main {
        medium ip
        domain "224.0.23.12"
        project_installation_id 1.0
    }

    line 1 lighting {
        medium tp1

        device switch {
            # the switch by the door
            product package:"sha256:1111111111111111111111111111111111111111111111111111111111111111"
            catalog_item "M-00FA_H-1_P-1_CI-1"
            address 1.1.10
        }

        segment 1 garden {
            medium rf
            domain "00:FA:12:34:56:78"
            coupler media {
                product package:"sha256:1111111111111111111111111111111111111111111111111111111111111111"
                catalog_item "M-00FA_H-1_P-1_CI-1"
                address 1.1.200
            }
            device sensor {
                product package:"sha256:1111111111111111111111111111111111111111111111111111111111111111"
                catalog_item "M-00FA_H-1_P-1_CI-1"
                address 1.1.201
            }
        }
    }

    line 2 attic {
        medium tp1
    }
}
"#;

    fn bench() -> AuthoredProject {
        AuthoredProject::parse(BENCH).expect("the bench parses")
    }

    fn id(name: &str) -> ProjectDeviceId {
        name.parse().expect("test identifier")
    }

    fn segment(area: u8, line: u8, segment: u8) -> Option<SegmentRef> {
        Some(SegmentRef { area, line, segment })
    }

    fn tp_line(number: u8, name: &str) -> LineDraft {
        LineDraft { number, name: name.into(), medium: Medium::Tp1, domain: None, ip: None }
    }

    /// Parse an edit's result, which every edit must leave parseable.
    fn reparsed(source: String) -> AuthoredProject {
        AuthoredProject::parse(&*source).unwrap_or_else(|error| panic!("{error}\n{source}"))
    }

    #[test]
    fn areas_are_added_in_order_renamed_and_removed_when_empty() {
        let project = reparsed(bench().render_area_add(0, "backbone").expect("area 0 is added"));
        assert!(project.source().contains("area 0 backbone {\n}\n\narea 1 bench {"));

        let project = reparsed(project.render_area_add(2, "garage").expect("area 2 is added"));
        assert!(project.source().ends_with("}\n\narea 2 garage {\n}\n"));

        let names: Vec<_> = project.topology_tree().iter().map(|area| area.number).collect();

        assert_eq!(names, [0, 1, 2]);

        let project = reparsed(project.render_area_update(2, 3, "shed").expect("an empty area is renumbered"));
        assert!(project.source().contains("area 3 shed {"));
        assert!(matches!(project.render_area_update(1, 4, "bench"), Err(RenderError::NotEmpty(_))));
        assert!(matches!(project.render_area_add(1, "again"), Err(RenderError::Duplicate(_))));
        assert!(matches!(project.render_area_add(5, " "), Err(RenderError::EmptyName)));

        let project = reparsed(project.render_area_remove(3).expect("an empty area goes"));
        assert!(!project.source().contains("shed"));
        assert!(matches!(project.render_area_remove(1), Err(RenderError::NotEmpty(_))));
    }

    #[test]
    fn a_container_name_is_free_text_and_quoted_only_where_it_must_be() {
        let project = reparsed(bench().render_area_update(1, 1, "Haus \"Süd\"").expect("area is renamed"));
        assert!(project.source().contains(r#"area 1 "Haus \"Süd\"" {"#));
        assert_eq!(project.topology_tree()[0].name, "Haus \"Süd\"");

        let project = reparsed(project.render_line_add(1, &tp_line(3, "1. OG")).expect("line is added"));
        let project = reparsed(project.render_line_update(1, 3, &tp_line(3, "attic_3")).expect("line is renamed"));
        assert!(project.source().contains("line 3 attic_3 {"));
    }

    #[test]
    fn a_line_is_added_between_its_neighbours_with_their_indentation() {
        let project = reparsed(bench().render_line_add(1, &tp_line(3, "cellar")).expect("line 3 is added"));
        assert!(project.source().contains(
            "    line 2 attic {\n        medium tp1\n    }\n    line 3 cellar {\n        medium tp1\n    }\n}"
        ));

        let rf = LineDraft {
            number: 4,
            name: "radio".into(),
            medium: Medium::Rf,
            domain: Some(DomainAddress::Rf([0, 0xFA, 1, 2, 3, 4])),
            ip: None,
        };
        let project = reparsed(project.render_line_add(1, &rf).expect("an RF line is added"));
        let line = project.line_topology(1, 4).expect("line 1.4 exists");
        assert_eq!((line.medium, line.domain), (Medium::Rf, rf.domain));

        assert!(matches!(bench().render_line_add(1, &tp_line(2, "twice")), Err(RenderError::Duplicate(_))));
        assert!(matches!(bench().render_line_add(7, &tp_line(1, "nowhere")), Err(RenderError::UnknownArea(7))));

        let missing_ip =
            LineDraft { medium: Medium::Ip, domain: Some(DomainAddress::Ip([224, 0, 23, 12])), ..tp_line(5, "ip") };

        assert!(matches!(bench().render_line_add(1, &missing_ip), Err(RenderError::InvalidIpLine { .. })));
    }

    #[test]
    fn a_line_header_is_replaced_and_comments_around_it_stay() {
        let ip = LineDraft {
            number: 0,
            name: "backbone".into(),
            medium: Medium::Ip,
            domain: Some(DomainAddress::Ip([239, 0, 0, 1])),
            ip: Some(IpLineConfiguration {
                project_installation_id: ProjectInstallationId::new(7, 1).expect("valid identifier"),
                multicast_latency_tolerance_ms: Some(2000),
                sync_latency_fraction: Some(10),
                routing: None,
            }),
        };
        let project = reparsed(bench().render_line_update(1, 0, &ip).expect("the header is replaced"));
        assert!(project.source().contains(
            "    # the backbone of the bench\n    line 0 backbone {\n        medium ip\n        domain \"239.0.0.1\"\n        project_installation_id 7.1\n        multicast_latency_tolerance 2000\n        sync_latency_fraction 10\n    }"
        ));
        assert_eq!(project.line_topology(1, 0).and_then(|line| line.ip), ip.ip);

        let again = project.render_line_update(1, 0, &ip).expect("the same header again");
        assert_eq!(again, project.source(), "an unchanged header renders the same source");

        assert!(matches!(bench().render_line_update(1, 1, &tp_line(5, "lighting")), Err(RenderError::NotEmpty(_))));

        let project = reparsed(bench().render_line_update(1, 2, &tp_line(5, "loft")).expect("an empty line renumbers"));
        assert!(project.source().contains("line 5 loft {"));
    }

    #[test]
    fn a_line_and_an_area_are_renumbered_with_all_addresses_on_them() {
        let interface = r#"        project_installation_id 1.0
        device interface {
            product package:"sha256:1111111111111111111111111111111111111111111111111111111111111111"
            catalog_item "M-00FA_H-1_P-1_CI-1"
            address 1.0.1
            ip_assignment dhcp
            multicast_ttl 16
            friendly_name "Interface"
            additional_address 1.0.2 # the first tunnel
        }
"#;
        let source = BENCH.replace("        project_installation_id 1.0\n", interface);
        let project = reparsed(source.clone());

        let on_line = project.render_line_renumber(1, 1, 5).expect("the number is free");
        let expected = source.replace("line 1 lighting", "line 5 lighting").replace(" 1.1.", " 1.5.");
        assert_eq!(on_line, expected);
        assert_eq!(reparsed(on_line).devices[&id("sensor")].place, segment(1, 5, 1));

        let tunnels = project.render_line_renumber(1, 0, 7).expect("the number is free");
        assert_eq!(tunnels, source.replace("line 0 main", "line 7 main").replace(" 1.0.", " 1.7."));

        let in_area = project.render_area_renumber(1, 4).expect("the number is free");
        let expected =
            source.replace("area 1 bench", "area 4 bench").replace(" 1.1.", " 4.1.").replace(" 1.0.", " 4.0.");
        assert_eq!(in_area, expected);
        assert_eq!(reparsed(in_area).devices[&id("interface")].place.map(|at| at.area), Some(4));

        assert_eq!(project.render_line_renumber(1, 1, 1).expect("it has the number already"), source);
        assert!(matches!(project.render_line_renumber(1, 1, 2), Err(RenderError::Duplicate(_))));
        assert!(matches!(project.render_line_renumber(1, 1, 16), Err(RenderError::InvalidNumber)));
        assert!(matches!(project.render_area_renumber(1, 16), Err(RenderError::InvalidNumber)));
        assert!(matches!(project.render_area_renumber(2, 3), Err(RenderError::UnknownArea(2))));
    }

    #[test]
    fn a_line_does_not_take_an_address_that_something_else_has() {
        let sender = "ga a = 1/0/1\nnet a : 1.001 { security automatic }\nexternal_sender legacy { address 1.5.10 data_secure disabled on a }\n";
        let project = reparsed(BENCH.replace("area 1 bench", &format!("{sender}area 1 bench")));

        assert!(matches!(project.render_line_renumber(1, 1, 5), Err(RenderError::AddressInUse(_))));
        assert!(project.render_line_renumber(1, 1, 6).is_ok());
    }

    #[test]
    fn a_line_is_removed_only_without_devices() {
        let project = reparsed(bench().render_line_remove(1, 2).expect("the empty line goes"));

        assert!(!project.source().contains("attic"));
        assert!(project.source().ends_with("        }\n    }\n}\n"));
        assert!(matches!(bench().render_line_remove(1, 1), Err(RenderError::NotEmpty(_))));
    }

    #[test]
    fn a_segment_is_added_with_its_coupler_and_removed_with_it() {
        let segment = SegmentDraft {
            number: 2,
            name: "porch".into(),
            medium: Medium::Rf,
            domain: Some(DomainAddress::Rf([0, 0xFA, 9, 9, 9, 9])),
        };
        let mut coupler = crate::syntax::render::tests::draft();
        coupler.id = id("porch_coupler");
        coupler.place = self::segment(1, 2, 2);
        coupler.address = Some(IndividualAddress::new(1, 2, 100));
        coupler.medium = Some(Medium::Rf);
        coupler.domain = segment.domain;
        coupler.objects.clear();
        coupler.nets.clear();

        let project = reparsed(bench().render_segment_add(1, 2, &segment, &coupler).expect("the segment is added"));
        let attic = &project.topology_tree()[0].lines[2];
        assert_eq!(attic.segments[0].coupler, id("porch_coupler"));
        assert!(project.source().contains("        segment 2 porch {\n            medium rf\n            domain \"00:FA:09:09:09:09\"\n            coupler porch_coupler {\n"));

        let project = reparsed(project.render_segment_remove(1, 2, 2).expect("an empty segment goes"));
        assert!(!project.source().contains("porch"));
        assert!(matches!(bench().render_segment_remove(1, 1, 1), Err(RenderError::NotEmpty(_))));
        assert!(matches!(bench().render_device_remove(&id("media")), Err(RenderError::CouplerOfSegment(_))));
    }

    #[test]
    fn a_segment_is_renamed_and_renumbered_in_place() {
        let segment = SegmentDraft {
            number: 4,
            name: "orchard".into(),
            medium: Medium::Rf,
            domain: Some(DomainAddress::Rf([0, 0xFA, 0x12, 0x34, 0x56, 0x78])),
        };
        let project = reparsed(bench().render_segment_update(1, 1, 1, &segment).expect("the segment is updated"));

        assert!(project.source().contains("segment 4 orchard {\n            medium rf\n            domain \"00:FA:12:34:56:78\"\n            coupler media {"));
        assert_eq!(project.segment_of_device(&id("sensor")).map(|at| at.segment), Some(4));
    }

    #[test]
    fn a_device_moves_with_its_comments_to_another_line() {
        let project = reparsed(
            bench()
                .render_device_move(&id("switch"), segment(1, 2, 0), Some(IndividualAddress::new(1, 2, 3)))
                .expect("it moves"),
        );
        let attic = &project.topology_tree()[0].lines[2];
        assert_eq!(attic.devices, [id("switch")]);
        assert!(project.source().contains(
            "    line 2 attic {\n        medium tp1\n        device switch {\n            # the switch by the door\n"
        ));
        assert!(project.source().contains("            address 1.2.3\n        }\n    }\n}"));
        assert_eq!(project.devices[&id("switch")].address, Some(IndividualAddress::new(1, 2, 3)));

        // Into a sub-segment, one level deeper.
        let project = reparsed(
            bench()
                .render_device_move(&id("switch"), segment(1, 1, 1), Some(IndividualAddress::new(1, 1, 202)))
                .expect("it moves"),
        );

        assert_eq!(project.segment_of_device(&id("switch")).map(|at| at.segment), Some(1));
        assert!(project.source().contains("            device switch {\n                # the switch by the door\n"));
    }

    /// A line whose devices each have a comment above them and a blank
    /// line between them.
    const SPACED: &str = r#"area 1 bench {
    line 1 lighting {
        medium tp1

        # by the door
        device door {
            product package:"sha256:1111111111111111111111111111111111111111111111111111111111111111"
            catalog_item "M-00FA_H-1_P-1_CI-1"
            address 1.1.10
        }

        # by the window
        device window {
            product package:"sha256:1111111111111111111111111111111111111111111111111111111111111111"
            catalog_item "M-00FA_H-1_P-1_CI-1"
            address 1.1.11
        }
    }

    line 2 attic {
        medium tp1
    }
}
"#;

    #[test]
    fn a_moved_device_takes_its_comment_and_leaves_no_blank_line_behind() {
        let project = AuthoredProject::parse(SPACED).expect("the source parses");

        // The last device: the blank line above it separates nothing once
        // it is gone.
        let source = project
            .render_device_move(&id("window"), segment(1, 2, 0), Some(IndividualAddress::new(1, 2, 1)))
            .expect("it moves");
        assert!(source.contains("            address 1.1.10\n        }\n    }\n\n    line 2 attic {"), "{source}");
        assert!(
            source
                .contains("    line 2 attic {\n        medium tp1\n        # by the window\n        device window {\n")
        );
        reparsed(source);

        // The first device: one blank line still separates the line's
        // medium from the device after it.
        let source = project
            .render_device_move(&id("door"), segment(1, 2, 0), Some(IndividualAddress::new(1, 2, 1)))
            .expect("it moves");
        assert!(source.contains("        medium tp1\n\n        # by the window\n        device window {"), "{source}");
        assert!(!source.contains("\n\n\n"), "{source}");
        assert!(source.contains("        # by the door\n        device door {"));
        reparsed(source);
    }

    #[test]
    fn a_removed_device_takes_its_comment_and_leaves_no_blank_line_behind() {
        let project = AuthoredProject::parse(SPACED).expect("the source parses");

        let source = project.render_device_remove(&id("window")).expect("it goes");
        assert!(!source.contains("by the window"));
        assert!(source.contains("            address 1.1.10\n        }\n    }\n"), "{source}");

        let source = project.render_device_remove(&id("door")).expect("it goes");
        assert!(!source.contains("by the door"));
        assert!(source.contains("        medium tp1\n\n        # by the window\n"), "{source}");
    }

    #[test]
    fn a_device_keeps_its_place_when_only_its_address_changes() {
        let source = bench()
            .render_device_move(&id("switch"), segment(1, 1, 0), Some(IndividualAddress::new(1, 1, 11)))
            .expect("it moves");
        assert_eq!(source, BENCH.replace("address 1.1.10", "address 1.1.11"));
    }

    #[test]
    fn a_move_is_refused_where_the_address_or_role_does_not_fit() {
        let project = bench();

        assert!(matches!(
            project.render_device_move(&id("switch"), segment(1, 1, 0), Some(IndividualAddress::new(1, 1, 201))),
            Err(RenderError::AddressInUse(_))
        ));
        assert!(matches!(
            project.render_device_move(&id("switch"), segment(1, 1, 0), Some(IndividualAddress::new(1, 1, 0))),
            Err(RenderError::MissingRouting { .. })
        ));
        assert!(matches!(
            project.render_device_move(&id("switch"), segment(1, 3, 0), Some(IndividualAddress::new(1, 3, 1))),
            Err(RenderError::UnknownLine { area: 1, line: 3 })
        ));
        assert!(matches!(
            project.render_device_move(&id("media"), segment(1, 2, 0), Some(IndividualAddress::new(1, 2, 1))),
            Err(RenderError::CouplerOfSegment(_))
        ));
    }

    #[test]
    fn a_device_leaves_its_line_and_comes_back_as_it_was() {
        let project = reparsed(bench().render_device_move(&id("switch"), None, None).expect("it leaves"));
        let switch = &project.devices[&id("switch")];
        assert_eq!((switch.place, switch.medium, switch.address), (None, None, None));
        assert_eq!(project.devices_without_line(), [id("switch")]);
        assert!(project.source().contains("\ndevice switch {\n    # the switch by the door\n"), "{}", project.source());

        let address = project.free_address(SegmentRef::main(1, 1));
        assert_eq!(address, Some(IndividualAddress::new(1, 1, 1)));
        let back = project.render_device_move(&id("switch"), segment(1, 1, 0), address).expect("it comes back");
        let back = reparsed(back);
        assert_eq!(back.devices[&id("switch")].address, address);
        assert_eq!(back.devices[&id("switch")].medium, Some(Medium::Tp1));
        assert!(back.source().contains("            address 1.1.1\n"), "{}", back.source());
    }

    #[test]
    fn a_device_on_a_line_can_be_without_an_address() {
        let project = bench();
        let without = project.render_device_move(&id("switch"), segment(1, 1, 0), None).expect("the address goes");
        assert_eq!(without, BENCH.replace("            address 1.1.10\n", ""));

        let project = reparsed(without);
        let errors = |project: &AuthoredProject| match project.validate_download() {
            Ok(_) => Vec::new(),
            Err(error) => error.diagnostics().to_vec(),
        };
        assert_eq!(errors(&project), errors(&bench()), "the others can be loaded all the same");
        assert_eq!(project.devices[&id("switch")].place, segment(1, 1, 0));

        let there = Some(IndividualAddress::new(1, 1, 10));
        let source = project.render_device_move(&id("switch"), segment(1, 1, 0), there).expect("it gets one");
        assert_eq!(reparsed(source).devices[&id("switch")].address, there);

        assert!(matches!(
            project.render_device_move(&id("switch"), None, there),
            Err(RenderError::AddressOutsideLine { .. })
        ));
    }

    #[test]
    fn a_device_is_removed_with_its_declaration_only() {
        let project = reparsed(bench().render_device_remove(&id("sensor")).expect("it goes"));

        assert!(!project.devices.contains_key(&id("sensor")));
        assert!(project.source().contains("                address 1.1.200\n            }\n        }"));
    }

    #[test]
    fn a_device_on_a_segment_of_another_medium_updates_against_its_segment() {
        let project = bench();
        let current = &project.devices[&id("sensor")];
        let mut draft = crate::syntax::render::tests::draft();
        draft.id = current.id.clone();
        draft.place = current.place;
        draft.address = current.address;
        draft.product = current.product.clone();
        draft.objects.clear();
        draft.nets.clear();

        // The line is TP1; the device is on the RF segment below it.
        draft.medium = Some(Medium::Rf);
        draft.domain = Some(DomainAddress::Rf([0, 0xFA, 0x12, 0x34, 0x56, 0x78]));
        reparsed(project.render_device_update(&draft).expect("the sensor updates against its segment"));
        draft.medium = Some(Medium::Tp1);
        draft.domain = None;

        assert!(matches!(project.render_device_update(&draft), Err(RenderError::MediumConflict { .. })));
    }

    #[test]
    fn a_segment_coupler_keeps_its_keyword_and_indentation_when_updated() {
        let project = bench();
        let current = &project.devices[&id("media")];
        let mut draft = crate::syntax::render::tests::draft();
        draft.id = current.id.clone();
        draft.place = current.place;
        draft.address = current.address;
        draft.product = current.product.clone();
        draft.medium = Some(Medium::Rf);
        draft.domain = Some(DomainAddress::Rf([0, 0xFA, 0x12, 0x34, 0x56, 0x78]));
        draft.objects.clear();
        draft.nets.clear();

        let source = project.render_device_update(&draft).expect("the coupler updates");
        let updated = reparsed(source);

        assert!(updated.source().contains("            coupler media {\n                product"));
        assert_eq!(updated.segment_of_device(&id("media")).map(|at| at.segment), Some(1));
    }
}
