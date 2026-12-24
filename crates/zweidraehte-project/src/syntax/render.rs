//! Focused project rendering used by non-interactive skeleton generation and
//! product-only editors. Existing projects are changed by replacing one
//! device declaration and inserting only newly referenced nets; unrelated
//! source, comments, and formatting remain byte-for-byte intact.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use thiserror::Error;
use zweidraehte_proto::address::{GroupAddress, IndividualAddress};

use super::attributes::Written;
use super::render_net::{added_nets, net_declaration};
use super::render_topology::apply;
use super::{AuthoredLine, AuthoredProject};
use crate::{
    CouplerRoutingPolicy, DataSecureMode, DeviceDetails, DomainAddress, FunctionId, InactiveObject, IpAssignment,
    IpDeviceConfiguration, IpLineConfiguration, IpServiceSecurity, Labels, Medium, MembershipRole, NetId,
    NetSecurityPolicy, ObjectFlagOverrides, ObjectPriority, ObjectTexts, ParamValue, ParameterAssignment,
    ProductReference, ProjectDeviceId, ProjectDeviceRf, ProjectObjectConfiguration, SegmentRef, SpaceId, TradeId,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DraftNet {
    pub id: NetId,
    pub labels: Labels,
    pub address: GroupAddress,
    pub dpt: Option<String>,
    pub central: bool,
    pub unfiltered: bool,
    pub security: NetSecurityPolicy,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProjectDeviceDraft {
    pub id: ProjectDeviceId,
    pub labels: Labels,
    /// The space of the building the device is in. An editor that rewrites
    /// a device carries this and the labels over, as it does everything
    /// else the project says about it.
    pub location: Option<SpaceId>,
    pub details: DeviceDetails,
    pub active: bool,
    /// Complete immutable package selector. A draft cannot name a package
    /// without also naming its exact `CatalogItem` leaf.
    pub product: ProductReference,
    /// The segment the device is on, if it is on any.
    pub place: Option<SegmentRef>,
    /// The address, which is one of the line in [`Self::place`]. A device can
    /// be without.
    pub address: Option<IndividualAddress>,
    /// Medium of the authored line which contains this device, if one does.
    pub medium: Option<Medium>,
    /// RF domain or KNX/IP routing multicast address shared by the line.
    pub domain: Option<DomainAddress>,
    /// Shared KNX/IP project identifier and secure-routing timing values.
    pub ip_line: Option<IpLineConfiguration>,
    /// The device's own KNX/IP settings (address assignment, TTL, name,
    /// additional addresses, security), for a device on a KNX/IP line or a
    /// KNXnet/IP router whose IP side the project declares.
    pub ip: Option<IpDeviceConfiguration>,
    pub routing: Option<CouplerRoutingPolicy>,
    pub serial: Option<[u8; 6]>,
    pub max_apdu: Option<u16>,
    pub data_secure: DataSecureMode,
    /// The device's RF switches and acknowledge slots. An editor that
    /// rewrites a device carries them over: the slots are project state
    /// that nothing derives.
    pub rf: ProjectDeviceRf,
    pub parameters: Vec<ParameterAssignment>,
    pub inactive_parameters: Vec<ParameterAssignment>,
    pub objects: BTreeMap<u16, ProjectObjectConfiguration>,
    pub inactive_objects: BTreeMap<String, InactiveObject>,
    pub nets: BTreeMap<NetId, DraftNet>,
}

#[derive(Debug, Error)]
pub enum RenderError {
    #[error("the project has no device `{0}`")]
    UnknownDevice(ProjectDeviceId),
    #[error("the project already has device `{0}`")]
    DuplicateDevice(ProjectDeviceId),
    #[error("device `{device}` cannot move outside its enclosing area/line through a local edit")]
    TopologyMove { device: ProjectDeviceId },
    #[error("net identifier `{0}` conflicts with an existing net")]
    NetConflict(NetId),
    #[error("the project has no net `{0}`")]
    UnknownNet(NetId),
    #[error("net `{0}` is still used by an external sender")]
    NetInUse(NetId),
    #[error("group address {0} is already in use")]
    GroupAddressInUse(GroupAddress),
    #[error("`{0}` is not a DPT of the form main.sub")]
    InvalidDpt(String),
    #[error("a name cannot be empty")]
    EmptyName,
    #[error("the project has no space `{0}`")]
    UnknownSpace(SpaceId),
    #[error("space `{0}` cannot be moved into itself")]
    SpaceInItself(SpaceId),
    #[error("the project has no function `{0}`")]
    UnknownFunction(FunctionId),
    #[error("`{0}` is not a valid function type; the Master Data defines them, such as `FT-1`")]
    InvalidFunctionType(String),
    #[error("the project has no trade `{0}`")]
    UnknownTrade(TradeId),
    #[error("trade `{0}` cannot be moved into itself")]
    TradeInItself(TradeId),
    #[error("area {area}, line {line} uses {existing:?}, not {requested:?}")]
    MediumConflict { area: u8, line: u8, existing: Medium, requested: Medium },
    #[error("area {area}, line {line} uses domain {existing:?}, not {requested:?}")]
    DomainConflict { area: u8, line: u8, existing: Option<DomainAddress>, requested: Option<DomainAddress> },
    #[error("{medium:?} requires a {expected} domain address")]
    InvalidDomain { medium: Medium, expected: &'static str },
    #[error("{medium:?} cannot declare a domain address")]
    UnexpectedDomain { medium: Medium },
    #[error("the all-zero and all-FF RF domain addresses are not commissioned domains")]
    InvalidRfDomain,
    #[error("the KNX/IP domain address is not multicast")]
    InvalidIpDomain,
    #[error("{medium:?} has incomplete or unexpected IP installation values")]
    InvalidIpLine { medium: Medium },
    #[error("address-zero topology coupler {address} requires an explicit `routing` policy")]
    MissingRouting { address: IndividualAddress },
    #[error("ordinary device {address} cannot declare a coupler `routing` policy")]
    UnexpectedRouting { address: IndividualAddress },
    #[error("the authored topology contains more than one area {area} or line {line}")]
    AmbiguousTopology { area: u8, line: u8 },
    #[error("the package selector's CatalogItem ID cannot be empty")]
    EmptyCatalogItem,
    #[error("the project language cannot be empty")]
    EmptyLanguage,
    #[error("the project has no area {0}")]
    UnknownArea(u8),
    #[error("the project has no line {area}.{line}")]
    UnknownLine { area: u8, line: u8 },
    #[error("line {area}.{line} has no segment {segment}")]
    UnknownSegment { area: u8, line: u8, segment: u8 },
    #[error("the project already has {0}")]
    Duplicate(String),
    #[error("{0} is not empty; its contents must be moved or deleted first")]
    NotEmpty(String),
    #[error("`{0}` is the coupler of its segment; delete the segment instead")]
    CouplerOfSegment(ProjectDeviceId),
    #[error("address {address} is not on the line of its device")]
    AddressOutsideLine { address: IndividualAddress },
    #[error("`{0}` has additional addresses on its line, which must be deleted first")]
    AdditionalAddresses(ProjectDeviceId),
    #[error("individual address {0} is already in use")]
    AddressInUse(IndividualAddress),
    #[error("area and line numbers are 0..15, segment numbers 1..255")]
    InvalidNumber,
}

/// Render a complete minimal one-device project.
///
/// The project has no building, so the draft names no location.
pub fn render_single_device_project(draft: &ProjectDeviceDraft) -> Result<String, RenderError> {
    if let Some(location) = &draft.location {
        return Err(RenderError::UnknownSpace(location.clone()));
    }

    validate_device(draft)?;

    let mut output = String::from("# KNX project generated by zweidraehte\n\n");
    render_nets(&mut output, draft.nets.values());
    output.push_str(&match draft.place {
        Some(place) => render_area(draft, place),
        None => render_device(draft, 0),
    });
    Ok(output)
}

impl AuthoredProject {
    /// Change only the project-wide presentation language.
    pub fn render_language_update(&self, language: Option<&str>) -> Result<String, RenderError> {
        if language.is_some_and(str::is_empty) {
            return Err(RenderError::EmptyLanguage);
        }

        if self.language.as_deref() == language {
            return Ok(self.source.clone());
        }

        let mut source = self.source.clone();

        match (self.language_value_span, self.language_decl_span, language) {
            (Some(value_span), Some(_), Some(language)) => {
                source.replace_range(value_span.start..value_span.end, &quote(language));
            }
            (_, Some(declaration_span), None) => remove_declaration(&mut source, declaration_span),
            (None, None, Some(language)) => source.insert_str(0, &format!("language {}\n\n", quote(language))),
            _ => unreachable!("language value and declaration spans are recorded together"),
        }

        Ok(source)
    }

    /// Change only a device's recorded physical serial number.
    ///
    /// Commissioning learns this value from the live device, so updating it
    /// must not re-render unrelated parameters, comments, or object links.
    /// Existing values are replaced in place; a newly learned value is
    /// inserted below the address, or below the product of a device without one.
    pub fn render_device_serial_update(
        &self,
        id: &ProjectDeviceId,
        serial: Option<[u8; 6]>,
    ) -> Result<String, RenderError> {
        let device = self.devices.get(id).ok_or_else(|| RenderError::UnknownDevice(id.clone()))?;
        if device.serial == serial {
            return Ok(self.source.clone());
        }

        let mut source = self.source.clone();
        match (device.serial_value_span, device.serial_decl_span, serial) {
            (Some(value_span), Some(_), Some(serial)) => {
                source.replace_range(value_span.start..value_span.end, &quote(&crate::format_serial(&serial)));
            }
            (_, Some(declaration_span), None) => {
                remove_declaration(&mut source, declaration_span);
            }
            (None, None, Some(serial)) => {
                insert_declaration_after(
                    &mut source,
                    device.head_span(),
                    &format!("serial {}", quote(&crate::format_serial(&serial))),
                );
            }
            _ => unreachable!("serial value and declaration spans are recorded together"),
        }

        Ok(source)
    }

    /// Change only the acknowledge slots of devices: each device in
    /// `slots` gets that `rf_ack_slots` block, or none where its map is
    /// empty.
    ///
    /// An allocator renumbers several devices at once and must not touch
    /// anything else of them. An existing block is replaced in place; a
    /// new one is put beside the address declaration.
    pub fn render_rf_ack_slots_update(
        &self,
        slots: &BTreeMap<ProjectDeviceId, BTreeMap<NetId, u8>>,
    ) -> Result<String, RenderError> {
        // Every edit is placed by a span of the authored source, so they
        // are made from the end of the source backwards: an edit then
        // never moves a span still to be used.
        let mut edits = Vec::new();
        for (id, slots) in slots {
            let device = self.devices.get(id).ok_or_else(|| RenderError::UnknownDevice(id.clone()))?;

            for net in slots.keys() {
                if !self.nets.contains_key(net) {
                    return Err(RenderError::UnknownNet(net.clone()));
                }
            }

            if device.rf.ack_slots == *slots {
                continue;
            }

            let anchor = device.rf.ack_slots_span.unwrap_or(device.head_span());
            edits.push((anchor.start, device, slots));
        }

        edits.sort_by_key(|(start, _, _)| std::cmp::Reverse(*start));

        let mut source = self.source.clone();

        for (_, device, slots) in edits {
            let declaration = (!slots.is_empty()).then(|| render_ack_slots(slots));

            match (device.rf.ack_slots_span, declaration) {
                (Some(span), Some(declaration)) => source.replace_range(span.start..span.end, &declaration),
                (Some(span), None) => remove_declaration(&mut source, span),
                (None, Some(declaration)) => insert_declaration_after(&mut source, device.head_span(), &declaration),
                (None, None) => {}
            }
        }

        Ok(source)
    }

    /// Add a device while preserving every existing authored byte.
    ///
    /// The new declaration is placed in an existing matching line when one
    /// exists; otherwise the smallest missing topology wrapper is appended.
    /// This keeps imports local without teaching frontends how to splice Pest
    /// source spans themselves.
    pub fn render_device_add(&self, draft: &ProjectDeviceDraft) -> Result<String, RenderError> {
        if self.devices.contains_key(&draft.id) {
            return Err(RenderError::DuplicateDevice(draft.id.clone()));
        }

        validate_draft(self, draft)?;

        let Some(place) = draft.place else {
            let (at, text) = appended(&self.source, &render_device(draft, 0));
            let mut replacements = added_nets(self, draft.nets.values());
            replacements.push((crate::SourceSpan { start: at, end: at }, text));

            return Ok(apply(&self.source, replacements));
        };
        let (area_number, line_number) = (place.area, place.line);
        let matching_areas: Vec<_> = self.areas.iter().filter(|area| area.number == area_number).collect();

        if matching_areas.len() > 1 {
            return Err(RenderError::AmbiguousTopology { area: area_number, line: line_number });
        }

        let (at, text) = if let Some(area) = matching_areas.first() {
            let matching_lines: Vec<_> = area.lines.iter().filter(|line| line.number == line_number).collect();

            if matching_lines.len() > 1 {
                return Err(RenderError::AmbiguousTopology { area: area_number, line: line_number });
            }

            if let Some(line) = matching_lines.first() {
                ensure_line_matches(line, area_number, draft)?;

                (closing_line_start(&self.source, line.span), format!("\n{}", render_device(draft, 8)))
            } else {
                (closing_line_start(&self.source, area.span), render_line(draft, place))
            }
        } else {
            appended(&self.source, &render_area(draft, place))
        };

        let mut replacements = added_nets(self, draft.nets.values());
        replacements.push((crate::SourceSpan { start: at, end: at }, text));

        Ok(apply(&self.source, replacements))
    }

    /// Return source with one device configuration replaced and newly used
    /// nets inserted before the first area. No file is written here.
    pub fn render_device_update(&self, draft: &ProjectDeviceDraft) -> Result<String, RenderError> {
        let current = self.devices.get(&draft.id).ok_or_else(|| RenderError::UnknownDevice(draft.id.clone()))?;
        if current.place != draft.place {
            return Err(RenderError::TopologyMove { device: draft.id.clone() });
        }

        validate_draft(self, draft)?;
        if let Some(place) = current.place {
            self.check_segment(place, draft)?;
        }

        // Pest's device span begins at the `device` keyword, after silent
        // whitespace has already been consumed. Replacing that span with a
        // string that also carries indentation leaves the old prefix behind,
        // shifting the declaration right on every save. Own the whole prefix
        // when the declaration starts on its own line and derive its canonical
        // child indentation from the enclosing area/line. Besides making saves
        // idempotent, this pulls files affected by the old bug back into place.
        let (device_span, rendered_device) = self.device_replacement(current, draft);
        let mut replacements = added_nets(self, draft.nets.values());
        replacements.push((device_span, rendered_device.trim_end().to_string()));

        for (id, net) in &draft.nets {
            if let Some(existing) = self.nets.get(id)
                && existing.security != net.security
            {
                replacements.push((existing.security_span, policy_name(net.security).to_string()));
            }
        }

        Ok(apply(&self.source, replacements))
    }

    /// Whether the medium and the values of the line that `draft` has are those
    /// of the segment at `place`.
    fn check_segment(&self, place: SegmentRef, draft: &ProjectDeviceDraft) -> Result<(), RenderError> {
        let line = self
            .areas
            .iter()
            .filter(|area| area.number == place.area)
            .flat_map(|area| area.lines.iter())
            .filter(|line| line.number == place.line)
            .collect::<Vec<_>>();
        if line.len() != 1 {
            return Err(RenderError::AmbiguousTopology { area: place.area, line: place.line });
        }

        // A device on a sub-segment has the segment's medium and domain,
        // and no KNX/IP line values: a sub-segment is never KNX/IP.
        match line[0].segments.iter().find(|segment| segment.number == place.segment) {
            Some(segment) if place.segment != 0 => {
                if Some(segment.medium) != draft.medium {
                    return Err(RenderError::MediumConflict {
                        area: place.area,
                        line: place.line,
                        existing: segment.medium,
                        requested: draft.medium.unwrap_or(segment.medium),
                    });
                }

                if segment.domain != draft.domain {
                    return Err(RenderError::DomainConflict {
                        area: place.area,
                        line: place.line,
                        existing: segment.domain,
                        requested: draft.domain,
                    });
                }

                if draft.ip_line.is_some() {
                    return Err(RenderError::InvalidIpLine { medium: segment.medium });
                }
            }
            _ => ensure_line_matches(line[0], place.area, draft)?,
        }

        Ok(())
    }

    fn device_replacement(
        &self,
        current: &crate::ProjectDevice,
        draft: &ProjectDeviceDraft,
    ) -> (crate::SourceSpan, String) {
        // A segment's coupler is declared with `coupler`, inside its segment;
        // every other device with `device`, inside its line or segment.
        let contains = |span: crate::SourceSpan| span.start <= current.span.start && current.span.end <= span.end;
        let enclosing = self.areas.iter().find_map(|area| {
            contains(area.span).then(|| {
                let line = area.lines.iter().find(|line| contains(line.span))?;
                Some((area, line, line.segments.iter().find(|segment| contains(segment.span))))
            })?
        });

        let keyword = match enclosing {
            Some((_, _, Some(segment))) if segment.coupler == current.id => DeviceKeyword::Coupler,
            _ => DeviceKeyword::Device,
        };

        let Some((device_line_start, _)) = declaration_indent(&self.source, current.span) else {
            // Compact one-line projects have non-whitespace before `device`.
            // Its separator remains outside the span, so the replacement must
            // begin directly with the keyword.
            return (current.span, render_declaration(draft, "", keyword));
        };

        let prefix = enclosing
            .and_then(|(area, line, segment)| {
                let (_, area_indent) = declaration_indent(&self.source, area.span)?;
                let (_, line_indent) = declaration_indent(&self.source, line.span)?;
                let indent_step =
                    line_indent.strip_prefix(area_indent).filter(|step| !step.is_empty()).unwrap_or("    ");

                let container_indent = match segment {
                    Some(segment) => declaration_indent(&self.source, segment.span)?.1,
                    None => line_indent,
                };

                Some(format!("{container_indent}{indent_step}"))
            })
            // Outside every area it stands at the margin.
            .unwrap_or_else(|| if current.place.is_some() { "        ".to_string() } else { String::new() });

        (
            crate::SourceSpan { start: device_line_start, end: current.span.end },
            render_declaration(draft, &prefix, keyword),
        )
    }
}

/// What can be said of a device without the project it goes into.
pub(super) fn validate_device(draft: &ProjectDeviceDraft) -> Result<(), RenderError> {
    validate_product_reference(&draft.product)?;
    validate_topology_draft(draft)
}

pub(super) fn validate_draft(project: &AuthoredProject, draft: &ProjectDeviceDraft) -> Result<(), RenderError> {
    validate_device(draft)?;

    // A device may already name a space the project lacks, which validation
    // reports. An unrelated edit of the device must not fail over it.
    let current = project.devices.get(&draft.id).and_then(|device| device.location.as_ref());
    if let Some(location) = draft.location.as_ref().filter(|location| Some(*location) != current) {
        project.space_for_edit(location)?;
    }

    for (id, net) in &draft.nets {
        if let Some(existing) = project.nets.get(id)
            && (existing.address != net.address || existing.dpt != net.dpt)
        {
            return Err(RenderError::NetConflict(id.clone()));
        }
    }

    Ok(())
}

fn validate_product_reference(product: &ProductReference) -> Result<(), RenderError> {
    let ProductReference::Package { catalog_item, .. } = product;

    if catalog_item.is_empty() {
        return Err(RenderError::EmptyCatalogItem);
    }

    Ok(())
}

fn validate_topology_draft(draft: &ProjectDeviceDraft) -> Result<(), RenderError> {
    let place = draft.place.map(|at| (at.area, at.line));
    if let Some(address) = draft.address
        && Some((address.area(), address.line())) != place
    {
        return Err(RenderError::AddressOutsideLine { address });
    }

    // Outside every line there is nothing that the values could be of.
    let (Some(medium), Some(_)) = (draft.medium, draft.place) else {
        let is_free = draft.medium.is_none() && draft.domain.is_none() && draft.ip_line.is_none();
        return if is_free && draft.place.is_none() {
            Ok(())
        } else {
            Err(RenderError::TopologyMove { device: draft.id.clone() })
        };
    };
    validate_domain(medium, draft.domain)?;

    match (medium, draft.ip_line.as_ref(), draft.ip.as_ref()) {
        (Medium::Ip, Some(line), Some(device)) => {
            if let Some(security) = &device.security
                && (IpLineConfiguration::multicast_latency_tolerance_ms_of(Some(line))
                    != security.multicast_latency_tolerance_ms
                    || IpLineConfiguration::sync_latency_fraction_of(Some(line)) != security.sync_latency_fraction
                    || IpLineConfiguration::routing_of(Some(line)) != security.routing)
            {
                return Err(RenderError::InvalidIpLine { medium });
            }
        }
        (Medium::Ip, Some(_), None) => {}
        // The coupler of a line has its KNX/IP side on the line above,
        // which the draft of one device does not hold. Whether there is
        // such a line, and whether its timing agrees, the project says
        // once the device is rendered into it. Any other device on another
        // medium has a KNX/IP side where its hardware is IP-enabled, which
        // its product says.
        (Medium::Tp1 | Medium::Pl110 | Medium::Rf, None, Some(_)) => {}
        (Medium::Ip, _, _) | (_, Some(_), _) => return Err(RenderError::InvalidIpLine { medium }),
        _ => {}
    }

    // A device without an address may turn out to be a coupler.
    let Some(address) = draft.address else { return Ok(()) };

    match (address.device() == 0, draft.routing) {
        (true, None) => Err(RenderError::MissingRouting { address }),
        (false, Some(_)) => Err(RenderError::UnexpectedRouting { address }),
        _ => Ok(()),
    }
}

/// Whether `domain` is the kind of domain address `medium` requires: none
/// on TP1, a commissioned six-octet one on RF, a multicast address on
/// KNX/IP, a domain number on PL110.
pub(super) fn validate_domain(medium: Medium, domain: Option<DomainAddress>) -> Result<(), RenderError> {
    match (medium, domain) {
        (Medium::Rf, Some(DomainAddress::Rf(domain))) if domain != [0; 6] && domain != [0xff; 6] => Ok(()),
        (Medium::Rf, Some(DomainAddress::Rf(_))) => Err(RenderError::InvalidRfDomain),
        (Medium::Rf, None) => Err(RenderError::InvalidDomain { medium, expected: "6-byte RF" }),
        (Medium::Ip, Some(DomainAddress::Ip(address))) if address[0] & 0xf0 == 0xe0 => Ok(()),
        (Medium::Ip, Some(DomainAddress::Ip(_))) => Err(RenderError::InvalidIpDomain),
        (Medium::Ip, None) => Err(RenderError::InvalidDomain { medium, expected: "IPv4 multicast" }),
        (Medium::Pl110, Some(DomainAddress::Pl(_))) => Ok(()),
        (Medium::Pl110, None) => Err(RenderError::InvalidDomain { medium, expected: "PL110 domain number" }),
        (Medium::Tp1, None) => Ok(()),
        (Medium::Tp1 | Medium::Pl110 | Medium::Rf | Medium::Ip, Some(_)) => {
            Err(RenderError::UnexpectedDomain { medium })
        }
    }
}

fn ensure_line_matches(line: &AuthoredLine, area: u8, draft: &ProjectDeviceDraft) -> Result<(), RenderError> {
    if Some(line.medium) != draft.medium {
        return Err(RenderError::MediumConflict {
            area,
            line: line.number,
            existing: line.medium,
            requested: draft.medium.unwrap_or(line.medium),
        });
    }

    if line.domain != draft.domain {
        return Err(RenderError::DomainConflict {
            area,
            line: line.number,
            existing: line.domain,
            requested: draft.domain,
        });
    }

    if line.ip != draft.ip_line {
        return Err(RenderError::InvalidIpLine { medium: line.medium });
    }

    Ok(())
}

pub(super) fn closing_line_start(source: &str, span: crate::SourceSpan) -> usize {
    let closing_brace = span.end.saturating_sub(1);
    source[..closing_brace].rfind('\n').map_or(closing_brace, |newline| newline + 1)
}

/// Return the declaration's line start and indentation when no syntax
/// precedes the declaration on that line.
pub(super) fn declaration_indent(source: &str, span: crate::SourceSpan) -> Option<(usize, &str)> {
    let start = span.start.min(source.len());
    let line_start = source[..start].rfind('\n').map_or(0, |newline| newline + 1);
    let prefix = &source[line_start..start];
    prefix.chars().all(|character| matches!(character, ' ' | '\t')).then_some((line_start, prefix))
}

fn insert_declaration_after(source: &mut String, anchor: crate::SourceSpan, declaration: &str) {
    let line_start = source[..anchor.start].rfind('\n').map_or(0, |newline| newline + 1);
    let prefix = &source[line_start..anchor.start];
    let line_end = source[anchor.end..].find('\n').map(|offset| anchor.end + offset);

    if prefix.chars().all(|character| matches!(character, ' ' | '\t')) {
        let insertion = format!("{prefix}{declaration}\n");
        match line_end {
            Some(line_end) => source.insert_str(line_end + 1, &insertion),
            None => source.push_str(&format!("\n{insertion}")),
        }
    } else {
        source.insert_str(anchor.end, &format!(" {declaration}"));
    }
}

pub(super) fn remove_declaration(source: &mut String, declaration: crate::SourceSpan) {
    let removed = removal_span(source, declaration);
    source.replace_range(removed.start..removed.end, "");
}

/// What goes with `declaration` when it is removed: its line where it has
/// one to itself, else the space behind it, so that what is left on the line
/// does not stand two spaces apart.
pub(super) fn removal_span(source: &str, declaration: crate::SourceSpan) -> crate::SourceSpan {
    let line_start = source[..declaration.start].rfind('\n').map_or(0, |newline| newline + 1);
    let line_end = source[declaration.end..].find('\n').map_or(source.len(), |offset| declaration.end + offset);
    let prefix = &source[line_start..declaration.start];
    let suffix = &source[declaration.end..line_end];

    if prefix.chars().all(|character| matches!(character, ' ' | '\t')) && suffix.trim().is_empty() {
        let end = if line_end < source.len() { line_end + 1 } else { line_end };

        crate::SourceSpan { start: line_start, end }
    } else {
        let end = declaration.end + usize::from(prefix.ends_with(' ') && suffix.starts_with(' '));

        crate::SourceSpan { end, ..declaration }
    }
}

/// Where `block` goes at the end of `source`, and the text to insert there.
pub(super) fn appended(source: &str, block: &str) -> (usize, String) {
    let mut extended = source.to_owned();
    append_block(&mut extended, block);

    (source.len(), extended.split_off(source.len()))
}

pub(super) fn append_block(source: &mut String, block: &str) {
    if !source.is_empty() && !source.ends_with('\n') {
        source.push('\n');
    }

    if !source.is_empty() && !source.ends_with("\n\n") {
        source.push('\n');
    }

    source.push_str(block);
}

fn render_area(draft: &ProjectDeviceDraft, place: SegmentRef) -> String {
    let mut output = String::new();
    writeln!(output, "area {} project {{", place.area).expect("String writes cannot fail");
    output.push_str(&render_line(draft, place));
    output.push_str("}\n");
    output
}

fn render_line(draft: &ProjectDeviceDraft, place: SegmentRef) -> String {
    let mut output = String::new();
    writeln!(output, "    line {} main {{", place.line).expect("String writes cannot fail");
    render_line_configuration(&mut output, "        ", draft);
    output.push_str(&render_device(draft, 8));
    output.push_str("    }\n");
    output
}

fn render_line_configuration(output: &mut String, prefix: &str, draft: &ProjectDeviceDraft) {
    let medium = draft.medium.expect("a device on a line was checked to have a medium");
    for declaration in header_declarations(medium, draft.domain, draft.ip_line) {
        writeln!(output, "{prefix}{declaration}").expect("String writes cannot fail");
    }

    output.push('\n');
}

/// The declarations of a line's or segment's header, in grammar order:
/// medium, domain, then the KNX/IP line values.
pub(super) fn header_declarations(
    medium: Medium,
    domain: Option<DomainAddress>,
    ip: Option<IpLineConfiguration>,
) -> Vec<String> {
    let mut declarations = vec![format!("medium {}", medium_name(medium))];

    if let Some(domain) = domain {
        declarations.push(format!("domain \"{domain}\""));
    }

    if let Some(ip) = ip {
        declarations.push(format!("project_installation_id {}", ip.project_installation_id));

        if let Some(value) = ip.multicast_latency_tolerance_ms {
            declarations.push(format!("multicast_latency_tolerance {value}"));
        }

        if let Some(value) = ip.sync_latency_fraction {
            declarations.push(format!("sync_latency_fraction {value}"));
        }

        if let Some(routing) = ip.routing {
            declarations.push(format!("ip_routing {}", ip_security_name(routing)));
        }
    }

    declarations
}

pub(super) fn render_nets<'a>(output: &mut String, nets: impl IntoIterator<Item = &'a DraftNet>) {
    let nets: Vec<_> = nets.into_iter().collect();
    for net in &nets {
        writeln!(output, "ga {} = {}", net.id, net.address).expect("String writes cannot fail");
    }
    if !nets.is_empty() {
        output.push('\n');
    }
    for net in &nets {
        writeln!(output, "{}", net_declaration(net)).expect("String writes cannot fail");
    }
    if !nets.is_empty() {
        output.push('\n');
    }
}

fn render_device(draft: &ProjectDeviceDraft, indent: usize) -> String {
    render_device_with_prefix(draft, &" ".repeat(indent))
}

fn render_device_with_prefix(draft: &ProjectDeviceDraft, prefix: &str) -> String {
    render_declaration(draft, prefix, DeviceKeyword::Device)
}

/// How a device is declared: as a device, or as the coupler of the
/// sub-segment it is declared on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DeviceKeyword {
    Device,
    Coupler,
}

pub(super) fn render_declaration(draft: &ProjectDeviceDraft, prefix: &str, keyword: DeviceKeyword) -> String {
    let nested = format!("{prefix}    ");
    let mut output = String::new();

    let keyword = match keyword {
        DeviceKeyword::Device => "device",
        DeviceKeyword::Coupler => "coupler",
    };

    writeln!(output, "{prefix}{keyword} {} {{", draft.id).expect("String writes cannot fail");

    let written = Written::device(&draft.labels, draft.location.as_ref(), &draft.details).declarations();
    let trades = draft.details.trades.iter().map(|trade| format!("trade {trade}"));
    for declaration in written.into_iter().chain(trades) {
        writeln!(output, "{nested}{declaration}").expect("String writes cannot fail");
    }

    if !draft.active {
        writeln!(output, "{nested}active false").expect("String writes cannot fail");
    }

    let ProductReference::Package { package, catalog_item } = &draft.product;
    writeln!(output, "{nested}product package:{}", quote(&package.to_string())).expect("String writes cannot fail");
    writeln!(output, "{nested}catalog_item {}", quote(catalog_item)).expect("String writes cannot fail");
    if let Some(address) = draft.address {
        writeln!(output, "{nested}address {address}").expect("String writes cannot fail");
    }

    if let Some(ip) = &draft.ip {
        match ip.assignment {
            IpAssignment::AutomaticDhcp => {
                writeln!(output, "{nested}ip_assignment dhcp").expect("String writes cannot fail");
            }
            IpAssignment::Fixed { address, subnet_mask, default_gateway } => {
                writeln!(output, "{nested}ip_assignment fixed").expect("String writes cannot fail");
                writeln!(output, "{nested}ip_address \"{}\"", ipv4(address)).expect("String writes cannot fail");
                writeln!(output, "{nested}subnet_mask \"{}\"", ipv4(subnet_mask)).expect("String writes cannot fail");
                writeln!(output, "{nested}default_gateway \"{}\"", ipv4(default_gateway))
                    .expect("String writes cannot fail");
            }
        }

        writeln!(output, "{nested}multicast_ttl {}", ip.multicast_ttl).expect("String writes cannot fail");
        writeln!(output, "{nested}friendly_name {}", quote(&ip.friendly_name)).expect("String writes cannot fail");

        for address in &ip.additional_individual_addresses {
            let says = draft.details.address_labels.get(address);
            let says = says.map(|labels| Written::default().net_labels(labels).declarations()).unwrap_or_default();
            let body = if says.is_empty() { String::new() } else { format!(" {{ {} }}", says.join(" ")) };

            writeln!(output, "{nested}additional_address {address}{body}").expect("String writes cannot fail");
        }

        if let Some(security) = &ip.security {
            writeln!(output, "{nested}ip_device_management {}", ip_security_name(security.device_management))
                .expect("String writes cannot fail");
            writeln!(output, "{nested}ip_tunnelling {}", ip_security_name(security.tunnelling))
                .expect("String writes cannot fail");

            for user in &ip.password_users {
                writeln!(output, "{nested}ip_password_user {user}").expect("String writes cannot fail");
            }

            for binding in &security.tunnelling_users {
                writeln!(output, "{nested}ip_tunnelling_user {} {}", binding.user_id, binding.address_index)
                    .expect("String writes cannot fail");
            }
        }
    }

    for (number, interface) in &draft.details.interfaces {
        writeln!(output, "{nested}bus_interface {number} {{").expect("String writes cannot fail");

        let labels = Written::default().net_labels(&interface.labels).declarations();
        for declaration in labels.into_iter().chain(interface.nets.iter().map(|net| format!("on {net}"))) {
            writeln!(output, "{nested}    {declaration}").expect("String writes cannot fail");
        }

        writeln!(output, "{nested}}}").expect("String writes cannot fail");
    }

    if let Some(routing) = draft.routing {
        writeln!(output, "{nested}routing {}", routing_name(routing)).expect("String writes cannot fail");
    }

    if let Some(serial) = draft.serial {
        writeln!(output, "{nested}serial \"{}\"", crate::format_serial(&serial)).expect("String writes cannot fail");
    }

    if let Some(max_apdu) = draft.max_apdu {
        writeln!(output, "{nested}max_apdu {max_apdu}").expect("String writes cannot fail");
    }

    writeln!(output, "{nested}data_secure {}", if draft.data_secure.is_enabled() { "enabled" } else { "disabled" })
        .expect("String writes cannot fail");

    // Both switches are off unless said; only a switch that is on is
    // written.
    if draft.rf.retransmitter {
        writeln!(output, "{nested}rf_retransmitter true").expect("String writes cannot fail");
    }

    if draft.rf.slow_resender {
        writeln!(output, "{nested}rf_slow_resender true").expect("String writes cannot fail");
    }

    if !draft.rf.ack_slots.is_empty() {
        writeln!(output, "{nested}{}", render_ack_slots(&draft.rf.ack_slots)).expect("String writes cannot fail");
    }

    let active = draft.parameters.iter().map(|parameter| ("", parameter));
    let inactive = draft.inactive_parameters.iter().map(|parameter| ("inactive ", parameter));

    for (keyword, parameter) in active.chain(inactive) {
        writeln!(output, "{nested}{keyword}param {} = {}", quote(&parameter.id), render_value(&parameter.value))
            .expect("String writes cannot fail");
    }

    let shown = draft
        .objects
        .values()
        .map(|object| (format!("object {}", object.com_object), InactiveObject::from(object.clone())));
    let hidden =
        draft.inactive_objects.iter().map(|(id, object)| (format!("inactive object {}", quote(id)), object.clone()));

    for (heading, object) in shown.chain(hidden) {
        writeln!(output, "\n{nested}{heading} {{").expect("String writes cannot fail");

        for declaration in Written::object(&object.texts).declarations() {
            writeln!(output, "{nested}    {declaration}").expect("String writes cannot fail");
        }

        for membership in &object.memberships {
            let keyword = if membership.role == MembershipRole::Primary { "on" } else { "also on" };

            writeln!(output, "{nested}    {keyword} {}", membership.net).expect("String writes cannot fail");
        }

        if object.flags != ObjectFlagOverrides::default() {
            let gap = if object.memberships.is_empty() && object.texts == ObjectTexts::default() { "" } else { "\n" };
            writeln!(output, "{gap}{nested}    flags {{").expect("String writes cannot fail");
            render_flags(&mut output, &nested, object.flags);
            writeln!(output, "{nested}    }}").expect("String writes cannot fail");
        }

        writeln!(output, "{nested}}}").expect("String writes cannot fail");
    }

    writeln!(output, "{prefix}}}").expect("String writes cannot fail");

    output
}

/// `rf_ack_slots { light 1 all_off 2 }`, on one line.
pub(super) fn render_ack_slots(slots: &BTreeMap<NetId, u8>) -> String {
    let entries = slots.iter().map(|(net, slot)| format!(" {net} {slot}")).collect::<String>();
    format!("rf_ack_slots {{{entries} }}")
}

fn render_flags(output: &mut String, prefix: &str, flags: ObjectFlagOverrides) {
    let entries = [
        ("communication", flags.communication),
        ("read", flags.read),
        ("write", flags.write),
        ("transmit", flags.transmit),
        ("update", flags.update),
        ("read_on_init", flags.read_on_init),
    ];
    for (name, value) in entries {
        if let Some(value) = value {
            writeln!(output, "{prefix}        {name} {value}").expect("String writes cannot fail");
        }
    }
    if let Some(priority) = flags.priority {
        writeln!(output, "{prefix}        priority {}", priority_name(priority)).expect("String writes cannot fail");
    }
}

/// `value` as a quoted string on one line. The grammar takes a line break
/// inside a string as it stands, but an edit that indents a declaration
/// anew works line by line.
pub(super) fn quote(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');

    for character in value.chars() {
        match character {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            '\t' => quoted.push_str("\\t"),
            other => quoted.push(other),
        }
    }

    quoted.push('"');
    quoted
}

fn render_value(value: &ParamValue) -> String {
    match value {
        ParamValue::Integer(value) => value.to_string(),
        ParamValue::Float(value) => value.to_string(),
        ParamValue::Text(value) => quote(value),
    }
}

pub(super) fn policy_name(policy: NetSecurityPolicy) -> &'static str {
    match policy {
        NetSecurityPolicy::Plain => "plain",
        NetSecurityPolicy::Automatic => "automatic",
        NetSecurityPolicy::Authentication => "authentication",
        NetSecurityPolicy::AuthenticationConfidentiality => "authentication_confidentiality",
    }
}

pub(super) fn medium_name(medium: Medium) -> &'static str {
    match medium {
        Medium::Tp1 => "tp1",
        Medium::Pl110 => "pl110",
        Medium::Rf => "rf",
        Medium::Ip => "ip",
    }
}

fn ip_security_name(mode: IpServiceSecurity) -> &'static str {
    match mode {
        IpServiceSecurity::Plain => "plain",
        IpServiceSecurity::Secure => "secure",
    }
}

fn ipv4(value: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", value[0], value[1], value[2], value[3])
}

fn routing_name(policy: CouplerRoutingPolicy) -> &'static str {
    match policy {
        CouplerRoutingPolicy::Filter => "filter",
        CouplerRoutingPolicy::RouteAll => "route_all",
        CouplerRoutingPolicy::BlockAll => "block_all",
    }
}

fn priority_name(priority: ObjectPriority) -> &'static str {
    match priority {
        ObjectPriority::System => "system",
        ObjectPriority::High => "high",
        ObjectPriority::Alarm => "alarm",
        ObjectPriority::Low => "low",
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::SourceSpan;

    /// A plain TP1 push button at 1.1.10 on net `switch`.
    pub(crate) fn draft() -> ProjectDeviceDraft {
        let net = DraftNet {
            id: NetId::new("switch").expect("literal is an identifier"),
            address: GroupAddress::from_three_level(1, 0, 1),
            labels: Labels::default(),
            dpt: Some("1.001".into()),
            central: false,
            unfiltered: false,
            security: NetSecurityPolicy::Automatic,
        };

        ProjectDeviceDraft {
            id: ProjectDeviceId::new("button").expect("literal is an identifier"),
            labels: Labels::default(),
            details: DeviceDetails::default(),
            location: None,
            active: true,
            product: ProductReference::Package {
                package: crate::ProjectPackageId::from_bytes([0x11; 32]),
                catalog_item: "M-00FA_H-1_P-1_CI-1".into(),
            },
            place: Some(SegmentRef::main(1, 1)),
            address: Some(IndividualAddress::new(1, 1, 10)),
            medium: Some(Medium::Tp1),
            domain: None,
            ip_line: None,
            ip: None,
            routing: None,
            serial: None,
            max_apdu: None,
            data_secure: DataSecureMode::Disabled,
            rf: ProjectDeviceRf::default(),
            parameters: Vec::new(),
            inactive_parameters: Vec::new(),
            inactive_objects: BTreeMap::new(),
            objects: BTreeMap::from([(0, ProjectObjectConfiguration {
                texts: ObjectTexts::default(),
                com_object: 0,
                memberships: vec![crate::ObjectMembership {
                    net: net.id.clone(),
                    role: MembershipRole::Primary,
                    span: SourceSpan { start: 0, end: 0 },
                }],
                flags: ObjectFlagOverrides { communication: Some(true), ..Default::default() },
                span: SourceSpan { start: 0, end: 0 },
            })]),
            nets: BTreeMap::from([(net.id.clone(), net)]),
        }
    }

    #[test]
    fn single_device_render_round_trips_through_the_grammar() {
        let source = render_single_device_project(&draft()).expect("draft renders");
        let parsed = AuthoredProject::parse(source).expect("rendered project parses");
        assert_eq!(parsed.devices.len(), 1);
        assert_eq!(parsed.nets.len(), 1);
        assert_eq!(parsed.language, None);
    }

    #[test]
    fn project_language_updates_without_rendering_devices() {
        let source = render_single_device_project(&draft()).expect("draft renders");
        let project = AuthoredProject::parse(source).expect("project parses");
        let source = project.render_language_update(Some("de-DE")).expect("language is added");
        let project = AuthoredProject::parse(source).expect("updated project parses");
        assert_eq!(project.language.as_deref(), Some("de-DE"));

        let source = project.render_language_update(Some("en-US")).expect("language is replaced");
        assert!(source.starts_with("language \"en-US\""));

        let project = AuthoredProject::parse(source).expect("updated project parses");
        let source = project.render_language_update(None).expect("language is removed");
        assert_eq!(AuthoredProject::parse(source).expect("updated project parses").language, None);
    }

    #[test]
    fn an_rf_line_domain_round_trips() {
        let mut rf = draft();
        rf.medium = Some(Medium::Rf);
        rf.domain = Some(DomainAddress::Rf([0x00, 0xFA, 0x12, 0x34, 0x56, 0x78]));

        let source = render_single_device_project(&rf).expect("RF draft renders");
        assert!(source.contains("domain \"00:FA:12:34:56:78\"\n\n        device"));

        let parsed = AuthoredProject::parse(source).expect("RF project parses");
        let topology = parsed.line_topology(1, 1).expect("line exists");
        assert_eq!(topology.domain, rf.domain);
    }

    #[test]
    fn tool_managed_ip_round_trips_line_and_device_values() {
        let mut ip = draft();
        ip.medium = Some(Medium::Ip);
        ip.domain = Some(DomainAddress::Ip([224, 0, 23, 12]));
        ip.ip_line = Some(IpLineConfiguration {
            project_installation_id: crate::ProjectInstallationId::new(42, 3).expect("valid project ID"),
            multicast_latency_tolerance_ms: Some(50),
            sync_latency_fraction: Some(4),
            routing: Some(IpServiceSecurity::Secure),
        });
        let user = std::num::NonZeroU8::new(1).expect("user one is nonzero");
        ip.ip = Some(IpDeviceConfiguration {
            assignment: IpAssignment::AutomaticDhcp,
            multicast_ttl: 16,
            friendly_name: "Main IP Router".into(),
            additional_individual_addresses: vec![IndividualAddress::new(1, 1, 11)],
            security: Some(crate::IpSecurityIntent {
                routing: IpServiceSecurity::Secure,
                device_management: IpServiceSecurity::Secure,
                tunnelling: IpServiceSecurity::Secure,
                multicast_latency_tolerance_ms: 50,
                sync_latency_fraction: 4,
                tunnelling_users: vec![crate::IpTunnellingUserBinding { user_id: user, address_index: 1 }],
            }),
            password_users: vec![user],
        });

        let source = render_single_device_project(&ip).expect("IP draft renders");
        assert!(source.contains("domain \"224.0.23.12\""));
        assert!(source.contains("project_installation_id 42.3"));
        assert!(source.contains("sync_latency_fraction 4\n        ip_routing secure\n"));
        assert!(source.contains("ip_tunnelling_user 1 1"));
        let parsed = AuthoredProject::parse(source).expect("rendered IP project parses");

        assert_eq!(parsed.line_topology(1, 1).expect("IP line").ip, ip.ip_line);
        assert_eq!(parsed.devices[&ip.id].ip, ip.ip);
    }

    #[test]
    fn coupler_routing_round_trips_without_becoming_a_line_default() {
        let mut coupler = draft();
        coupler.place = Some(SegmentRef::main(1, 1));
        coupler.address = Some(IndividualAddress::new(1, 1, 0));
        coupler.routing = Some(CouplerRoutingPolicy::Filter);

        let source = render_single_device_project(&coupler).expect("coupler renders");
        assert!(source.contains("address 1.1.0\n            routing filter"));

        let parsed = AuthoredProject::parse(source).expect("coupler project parses");
        let device = &parsed.devices[&coupler.id];
        assert_eq!(device.routing, coupler.routing);
        assert_eq!(device.coupler_role(), Some(crate::CouplerRole::Line));
    }

    #[test]
    fn package_selection_round_trips_with_the_device() {
        let mut draft = draft();
        draft.product = ProductReference::Package {
            package: crate::ProjectPackageId::from_bytes([0x22; 32]),
            catalog_item: "M-00FA_H-1_P-1_CI-2".into(),
        };
        let source = render_single_device_project(&draft).expect("draft renders");
        let parsed = AuthoredProject::parse(source).expect("rendered project parses");
        let device = &parsed.devices[&draft.id];
        assert_eq!(device.product, draft.product);
    }

    #[test]
    fn renderer_rejects_an_empty_catalog_item() {
        let mut incomplete = draft();
        let ProductReference::Package { catalog_item, .. } = &mut incomplete.product;
        catalog_item.clear();

        assert!(matches!(render_single_device_project(&incomplete), Err(RenderError::EmptyCatalogItem)));
    }

    #[test]
    fn inactive_device_render_round_trips_without_emitting_active_true() {
        let mut inactive = draft();
        inactive.active = false;

        let source = render_single_device_project(&inactive).expect("inactive draft renders");
        assert!(source.contains("active false"));
        assert!(!render_single_device_project(&draft()).expect("active draft renders").contains("active true"));

        let parsed = AuthoredProject::parse(source).expect("inactive project parses");
        assert!(!parsed.devices[&inactive.id].active);
    }

    #[test]
    fn serial_update_is_local_and_supports_set_replace_and_clear() {
        let source = render_single_device_project(&draft())
            .expect("draft renders")
            .replace("            address 1.1.10", "            address 1.1.10 # keep address comment");
        let project = AuthoredProject::parse(source).expect("project parses");
        let serial = [0x00, 0xFA, 0x12, 0x34, 0x56, 0x78];

        let set = project.render_device_serial_update(&draft().id, Some(serial)).expect("serial inserts");
        assert!(set.contains("address 1.1.10 # keep address comment\n            serial \"00FA:12345678\""));

        let project = AuthoredProject::parse(set).expect("serial-bearing project parses");
        let replacement = [0x00, 0xC5, 0xAA, 0xBB, 0xCC, 0xDD];
        let replaced = project.render_device_serial_update(&draft().id, Some(replacement)).expect("serial replaces");
        assert!(replaced.contains("serial \"00C5:AABBCCDD\""));
        assert!(replaced.contains("# keep address comment"));

        let project = AuthoredProject::parse(replaced).expect("replacement parses");
        let cleared = project.render_device_serial_update(&draft().id, None).expect("serial clears");
        assert!(!cleared.contains("serial "));
        assert!(cleared.contains("# keep address comment"));
        AuthoredProject::parse(cleared).expect("cleared project parses");
    }

    #[test]
    fn net_name_update_is_local_and_keeps_the_stable_identifier() {
        let source = "# before\nga switch = 1/0/1\nnet switch : 1.001 { security automatic } # after\n";
        let project = AuthoredProject::parse(source).expect("project parses");

        let renamed = project
            .render_net_name_update(&NetId::new("switch").expect("literal is an identifier"), "Kitchen button")
            .expect("name inserts");
        assert_eq!(
            renamed,
            "# before\nga switch = 1/0/1\nnet switch : 1.001 { name \"Kitchen button\" security automatic } # after\n"
        );
        let parsed = AuthoredProject::parse(renamed.clone()).expect("renamed project parses");
        assert_eq!(
            parsed.nets[&NetId::new("switch").expect("literal is an identifier")].labels.name.as_deref(),
            Some("Kitchen button")
        );

        let renamed_again = parsed
            .render_net_name_update(&NetId::new("switch").expect("literal is an identifier"), r#"Kitchen "button""#)
            .expect("existing name replaces");
        assert_eq!(renamed_again.matches("name ").count(), 1);
        assert!(renamed_again.contains(r#"name "Kitchen \"button\"""#));
        assert!(renamed_again.contains("ga switch = 1/0/1"), "the stable key namespace remains unchanged");
    }

    #[test]
    fn device_update_preserves_unrelated_comments_and_source() {
        let source = render_single_device_project(&draft()).expect("draft renders");
        let source = source.replace("area 1", "# topology comment\narea 1");
        let project = AuthoredProject::parse(source.clone()).expect("project parses");
        let mut changed = draft();
        changed.max_apdu = Some(40);
        let updated = project.render_device_update(&changed).expect("device updates");
        assert!(updated.contains("# topology comment"));
        assert!(updated.contains("max_apdu 40"));
        assert_eq!(
            &source[..source.find("# topology comment").expect("comment exists")],
            &updated[..updated.find("# topology comment").expect("comment exists")]
        );
    }

    #[test]
    fn a_device_update_carries_its_labels_and_location() {
        let source =
            format!("space room kitchen {{}}\n{}", render_single_device_project(&draft()).expect("draft renders"));
        let project = AuthoredProject::parse(source).expect("project parses");

        let mut placed = draft();
        placed.labels = Labels {
            name: Some("Taster Küche".into()),
            description: None,
            comment: Some("a\tb\r\nc".into()),
            ..Labels::default()
        };
        placed.location = Some(SpaceId::new("kitchen").expect("literal is an identifier"));

        let updated = project.render_device_update(&placed).expect("device updates");
        let device = &AuthoredProject::parse(updated).expect("updated project parses").devices[&placed.id];
        assert_eq!((&device.labels, &device.location), (&placed.labels, &placed.location));

        placed.location = Some(SpaceId::new("attic").expect("literal is an identifier"));
        assert!(matches!(project.render_device_update(&placed), Err(RenderError::UnknownSpace(_))));
        assert!(matches!(render_single_device_project(&placed), Err(RenderError::UnknownSpace(_))));
    }

    #[test]
    fn repeated_device_updates_are_indentation_idempotent() {
        let source = render_single_device_project(&draft()).expect("draft renders");
        let project = AuthoredProject::parse(source).expect("project parses");
        let once = project.render_device_update(&draft()).expect("first update renders");
        let reparsed = AuthoredProject::parse(once.clone()).expect("updated project parses");
        let twice = reparsed.render_device_update(&draft()).expect("second update renders");
        assert_eq!(twice, once);
    }

    #[test]
    fn device_update_repairs_accumulated_indentation() {
        let shifted = render_single_device_project(&draft())
            .expect("draft renders")
            .replace("        device button", "                    device button");
        let project = AuthoredProject::parse(shifted).expect("shifted project parses");
        let updated = project.render_device_update(&draft()).expect("device updates");
        assert!(updated.contains("        device button"));
        assert!(!updated.contains("                    device button"));
    }

    #[test]
    fn device_add_reuses_an_existing_line_without_reformatting_it() {
        let source = render_single_device_project(&draft())
            .expect("draft renders")
            .replace("        device button", "        # keep this comment\n        device button");
        let project = AuthoredProject::parse(source).expect("project parses");
        let mut added = draft();
        added.id = ProjectDeviceId::new("relay").expect("literal is an identifier");
        added.place = Some(SegmentRef::main(1, 1));
        added.address = Some(IndividualAddress::new(1, 1, 20));
        added.objects.clear();
        added.nets.clear();
        let source = project.render_device_add(&added).expect("device adds");
        let parsed = AuthoredProject::parse(source.clone()).expect("updated project parses");
        assert!(source.contains("# keep this comment"));
        assert!(parsed.devices.contains_key("button"));
        assert!(parsed.devices.contains_key("relay"));
    }

    #[test]
    fn device_add_creates_missing_line_and_area_wrappers() {
        let project = AuthoredProject::parse(render_single_device_project(&draft()).expect("draft renders"))
            .expect("project parses");
        let mut next_line = draft();
        next_line.id = ProjectDeviceId::new("next_line").expect("literal is an identifier");
        next_line.place = Some(SegmentRef::main(1, 2));
        next_line.address = Some(IndividualAddress::new(1, 2, 1));
        next_line.objects.clear();
        next_line.nets.clear();
        let with_line = project.render_device_add(&next_line).expect("line adds");
        let parsed = AuthoredProject::parse(with_line).expect("line project parses");
        assert_eq!(parsed.devices[&next_line.id].place, next_line.place);

        let mut next_area = draft();
        next_area.id = ProjectDeviceId::new("next_area").expect("literal is an identifier");
        next_area.place = Some(SegmentRef::main(2, 1));
        next_area.address = Some(IndividualAddress::new(2, 1, 1));
        next_area.objects.clear();
        next_area.nets.clear();
        let with_area = project.render_device_add(&next_area).expect("area adds");
        let parsed = AuthoredProject::parse(with_area).expect("area project parses");
        assert_eq!(parsed.devices[&next_area.id].place, next_area.place);
    }

    #[test]
    fn device_add_rejects_duplicate_ids_and_medium_conflicts() {
        let project = AuthoredProject::parse(render_single_device_project(&draft()).expect("draft renders"))
            .expect("project parses");

        assert!(matches!(project.render_device_add(&draft()), Err(RenderError::DuplicateDevice(_))));

        let mut rf = draft();
        rf.id = ProjectDeviceId::new("rf").expect("literal is an identifier");
        rf.place = Some(SegmentRef::main(1, 1));
        rf.address = Some(IndividualAddress::new(1, 1, 20));
        rf.medium = Some(Medium::Rf);
        rf.domain = Some(DomainAddress::Rf([0x00, 0xFA, 0x12, 0x34, 0x56, 0x78]));

        assert!(matches!(project.render_device_add(&rf), Err(RenderError::MediumConflict { .. })));
    }

    #[test]
    fn net_policy_update_replaces_only_the_policy_token() {
        let source = render_single_device_project(&draft()).expect("draft renders").replace(
            "net switch : 1.001 { security automatic }",
            "net switch : 1.001 {\n    security automatic # keep this comment\n}",
        );
        let project = AuthoredProject::parse(source).expect("project parses");
        let mut changed = draft();
        changed.nets.get_mut(&NetId::new("switch").expect("literal is an identifier")).expect("net exists").security =
            NetSecurityPolicy::AuthenticationConfidentiality;

        let updated = project.render_device_update(&changed).expect("net policy updates");
        assert!(updated.contains("security authentication_confidentiality # keep this comment"));
    }

    #[test]
    fn a_rewritten_device_keeps_its_rf_settings() {
        let mut draft = draft();
        draft.rf = ProjectDeviceRf {
            retransmitter: true,
            slow_resender: true,
            ack_slots: BTreeMap::from([(NetId::new("switch").expect("literal is an identifier"), 3)]),
            ack_slots_span: None,
        };

        let source = render_single_device_project(&draft).expect("draft renders");
        let parsed = AuthoredProject::parse(source).expect("rendered project parses");
        let rf = &parsed.devices[&draft.id].rf;

        assert!(rf.retransmitter && rf.slow_resender);
        assert_eq!(rf.ack_slots, draft.rf.ack_slots);
    }

    #[test]
    fn an_allocator_rewrites_only_the_slot_blocks() {
        let source = r#"ga light = 1/0/1
net light : 1.001 { security plain }
ga dim = 1/0/2
net dim : 1.001 { security plain }
area 1 house {
    line 1 garden {
        medium rf
        domain "00:FA:12:34:56:78"
        device first {
            product package:"sha256:0000000000000000000000000000000000000000000000000000000000000000"
            catalog_item "switch"
            address 1.1.1 # the first lamp
            rf_ack_slots { light 2 }
            object 1 { on light }
        }
        device second {
            product package:"sha256:0000000000000000000000000000000000000000000000000000000000000000"
            catalog_item "switch"
            address 1.1.2
            object 1 { on light also on dim }
        }
        device third {
            product package:"sha256:0000000000000000000000000000000000000000000000000000000000000000"
            catalog_item "switch"
            address 1.1.3
            rf_ack_slots { dim 1 }
            object 1 { on dim }
        }
    }
}
"#;
        let project = AuthoredProject::parse(source.to_owned()).expect("project parses");
        let id = |id: &str| ProjectDeviceId::new(id).expect("literal is an identifier");
        let slots = |entries: &[(&str, u8)]| {
            entries
                .iter()
                .map(|(net, slot)| (NetId::new(*net).expect("literal is an identifier"), *slot))
                .collect::<BTreeMap<_, _>>()
        };
        let changes = BTreeMap::from([
            (id("first"), slots(&[("light", 1)])),
            (id("second"), slots(&[("dim", 1), ("light", 2)])),
            (id("third"), slots(&[])),
        ]);

        let rendered = project.render_rf_ack_slots_update(&changes).expect("the slots render");
        let reparsed = AuthoredProject::parse(rendered.clone()).expect("the result parses");

        for (device, slots) in &changes {
            assert_eq!(&reparsed.devices[device].rf.ack_slots, slots, "{device}");
        }

        // A block is replaced in place, added under the address, or removed
        // with its line; a comment elsewhere in a device stays.
        assert!(rendered.contains("address 1.1.1 # the first lamp\n            rf_ack_slots { light 1 }\n"));
        assert!(rendered.contains("address 1.1.2\n            rf_ack_slots { dim 1 light 2 }\n"));
        assert!(rendered.contains("address 1.1.3\n            object 1 { on dim }"));

        // Unchanged devices are not touched.
        assert_eq!(project.render_rf_ack_slots_update(&BTreeMap::new()).expect("nothing to do"), source);
    }
}
