//! A complete project in one go, for an import.
//!
//! The other renderers change a project one thing at a time and leave the rest
//! of its source alone. Each of them needs the parsed result of the one
//! before, which takes too long for a project with a thousand addresses.

use std::fmt::Write as _;

use super::attributes::label_declarations;
use super::render::{
    DeviceKeyword, DraftNet, ProjectDeviceDraft, RenderError, quote, render_declaration, render_nets, validate_device,
};
use super::render_building::SpaceDraft;
use super::render_topology::{LineDraft, SegmentDraft, container_name};
use crate::GroupRange;

/// Everything a project says. What refers to something else does so by its
/// identifier; whether that is there is checked when the result is parsed and
/// validated.
#[derive(Debug, Clone, Default)]
pub struct ProjectDraft {
    /// Comment lines at the top of the file.
    pub heading: Vec<String>,
    pub ranges: Vec<GroupRangeDraft>,
    pub nets: Vec<DraftNet>,
    pub spaces: Vec<SpaceTreeDraft>,
    pub areas: Vec<AreaDraft>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRangeDraft {
    pub range: GroupRange,
    pub name: Option<String>,
    pub unfiltered: bool,
}

/// A space with the spaces in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceTreeDraft {
    pub space: SpaceDraft,
    pub spaces: Vec<SpaceTreeDraft>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AreaDraft {
    pub number: u8,
    pub name: String,
    pub lines: Vec<LineTreeDraft>,
}

/// A line with what is on it.
#[derive(Debug, Clone, PartialEq)]
pub struct LineTreeDraft {
    pub line: LineDraft,
    /// The devices of its main segment.
    pub devices: Vec<ProjectDeviceDraft>,
    pub segments: Vec<SegmentTreeDraft>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SegmentTreeDraft {
    pub segment: SegmentDraft,
    pub coupler: ProjectDeviceDraft,
    pub devices: Vec<ProjectDeviceDraft>,
}

const STEP: &str = "    ";

/// The source of the project that `draft` describes.
pub fn render_project(draft: &ProjectDraft) -> Result<String, RenderError> {
    let mut output = String::new();

    for line in draft.heading.iter().flat_map(|text| text.lines()) {
        writeln!(output, "# {line}").expect("String writes cannot fail");
    }
    if !draft.heading.is_empty() {
        output.push('\n');
    }

    // A range that says nothing is not declared.
    let mut ranges = draft.ranges.iter().filter(|range| range.name.is_some() || range.unfiltered).peekable();
    let has_ranges = ranges.peek().is_some();
    for range in ranges {
        write!(output, "group_range {}", range.range).expect("String writes cannot fail");
        if let Some(name) = &range.name {
            write!(output, " {}", quote(name)).expect("String writes cannot fail");
        }
        output.push_str(if range.unfiltered { " { unfiltered true }\n" } else { "\n" });
    }
    if has_ranges {
        output.push('\n');
    }

    render_nets(&mut output, &draft.nets);

    for space in &draft.spaces {
        render_space(&mut output, space, "");
    }
    if !draft.spaces.is_empty() {
        output.push('\n');
    }

    for area in &draft.areas {
        render_area(&mut output, area)?;
    }

    Ok(output)
}

fn render_space(output: &mut String, draft: &SpaceTreeDraft, prefix: &str) {
    let nested = format!("{prefix}{STEP}");

    writeln!(output, "{prefix}space {} {} {{", draft.space.kind.as_str(), draft.space.id)
        .expect("String writes cannot fail");
    for declaration in label_declarations(&draft.space.labels) {
        writeln!(output, "{nested}{declaration}").expect("String writes cannot fail");
    }
    for space in &draft.spaces {
        render_space(output, space, &nested);
    }
    writeln!(output, "{prefix}}}").expect("String writes cannot fail");
}

fn render_area(output: &mut String, area: &AreaDraft) -> Result<(), RenderError> {
    writeln!(output, "area {} {} {{", area.number, container_name(&area.name)).expect("String writes cannot fail");

    for LineTreeDraft { line, devices, segments } in &area.lines {
        line.validate()?;
        writeln!(output, "{STEP}line {} {} {{", line.number, container_name(&line.name))
            .expect("String writes cannot fail");

        let nested = STEP.repeat(2);
        for declaration in line.header() {
            writeln!(output, "{nested}{declaration}").expect("String writes cannot fail");
        }
        render_devices(output, devices, &nested)?;

        for SegmentTreeDraft { segment, coupler, devices } in segments {
            segment.validate()?;
            validate_device(coupler)?;
            writeln!(output, "\n{nested}segment {} {} {{", segment.number, container_name(&segment.name))
                .expect("String writes cannot fail");

            let inner = STEP.repeat(3);
            for declaration in segment.header() {
                writeln!(output, "{inner}{declaration}").expect("String writes cannot fail");
            }
            output.push('\n');
            output.push_str(&render_declaration(coupler, &inner, DeviceKeyword::Coupler));
            render_devices(output, devices, &inner)?;
            writeln!(output, "{nested}}}").expect("String writes cannot fail");
        }

        writeln!(output, "{STEP}}}").expect("String writes cannot fail");
    }

    output.push_str("}\n");

    Ok(())
}

fn render_devices(output: &mut String, devices: &[ProjectDeviceDraft], prefix: &str) -> Result<(), RenderError> {
    for device in devices {
        validate_device(device)?;
        output.push('\n');
        output.push_str(&render_declaration(device, prefix, DeviceKeyword::Device));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use zweidraehte_proto::address::{GroupAddress, IndividualAddress};

    use super::*;
    use crate::{
        AuthoredProject, Labels, Medium, NetId, NetSecurityPolicy, ProductReference, ProjectDeviceId, ProjectPackageId,
        SegmentRef, SpaceId, SpaceKind,
    };

    fn device(id: &str, address: IndividualAddress) -> ProjectDeviceDraft {
        ProjectDeviceDraft {
            id: ProjectDeviceId::new(id).expect("literal is an identifier"),
            labels: Labels { name: Some(format!("The {id}")), ..Labels::default() },
            location: Some(SpaceId::new("hall").expect("literal is an identifier")),
            active: true,
            product: ProductReference::Package {
                package: ProjectPackageId::from_bytes([0xaa; 32]),
                catalog_item: "item".into(),
            },
            address,
            medium: Medium::Tp1,
            domain: None,
            ip_line: None,
            ip: None,
            routing: None,
            serial: None,
            max_apdu: None,
            data_secure: Default::default(),
            rf: Default::default(),
            parameters: Vec::new(),
            inactive_parameters: Vec::new(),
            objects: Default::default(),
            nets: Default::default(),
        }
    }

    #[test]
    fn a_whole_project_is_read_back_as_it_was_described() {
        let space = |id: &str, kind, name: &str, spaces| SpaceTreeDraft {
            space: SpaceDraft {
                id: SpaceId::new(id).expect("literal is an identifier"),
                kind,
                labels: Labels { name: Some(name.into()), ..Labels::default() },
            },
            spaces,
        };
        let draft = ProjectDraft {
            heading: vec!["Imported\nfrom a file".into()],
            ranges: vec![
                GroupRangeDraft {
                    range: GroupRange::new(1, None).expect("a range"),
                    name: Some("\"Lights\"".into()),
                    unfiltered: false,
                },
                GroupRangeDraft { range: GroupRange::new(1, Some(2)).expect("a range"), name: None, unfiltered: true },
                GroupRangeDraft { range: GroupRange::new(3, None).expect("a range"), name: None, unfiltered: false },
            ],
            nets: vec![DraftNet {
                id: NetId::new("hall_light").expect("literal is an identifier"),
                labels: Labels::default(),
                address: GroupAddress::from_three_level(1, 2, 3),
                dpt: Some("1.001".into()),
                central: true,
                unfiltered: false,
                security: NetSecurityPolicy::Automatic,
            }],
            spaces: vec![space("house", SpaceKind::Building, "House", vec![space(
                "hall",
                SpaceKind::Room,
                "Hall",
                vec![],
            )])],
            areas: vec![AreaDraft {
                number: 1,
                name: "Ground floor".into(),
                lines: vec![LineTreeDraft {
                    line: LineDraft { number: 1, name: "main".into(), medium: Medium::Tp1, domain: None, ip: None },
                    devices: vec![device("button", IndividualAddress::new(1, 1, 10))],
                    segments: vec![SegmentTreeDraft {
                        segment: SegmentDraft { number: 2, name: "Attic".into(), medium: Medium::Tp1, domain: None },
                        coupler: device("coupler", IndividualAddress::new(1, 1, 64)),
                        devices: vec![device("lamp", IndividualAddress::new(1, 1, 65))],
                    }],
                }],
            }],
        };

        let source = render_project(&draft).expect("the draft is complete");
        let project = AuthoredProject::parse(source.clone()).expect("the project is in its own grammar");

        assert!(source.starts_with("# Imported\n# from a file\n\n"));
        let ranges: Vec<_> =
            project.group_ranges.values().map(|range| (range.name.as_deref(), range.unfiltered)).collect();
        assert_eq!(ranges, [(Some("\"Lights\""), false), (None, true)], "the one that says nothing is left out");
        assert!(project.nets.values().all(|net| net.central));
        assert_eq!(project.building_tree()[0].spaces[0].devices.len(), 3);

        let lamp = &project.devices[&ProjectDeviceId::new("lamp").expect("literal is an identifier")];
        assert_eq!(lamp.segment_ref(), SegmentRef { area: 1, line: 1, segment: 2 });
        assert_eq!(
            project.segment(lamp.segment_ref()).and_then(|segment| segment.router).as_ref().map(|id| id.as_str()),
            Some("coupler")
        );
    }

    #[test]
    fn a_device_without_a_catalogue_entry_is_refused() {
        let mut nameless = device("button", IndividualAddress::new(1, 1, 10));
        nameless.product =
            ProductReference::Package { package: ProjectPackageId::from_bytes([0; 32]), catalog_item: String::new() };
        let line = LineDraft { number: 1, name: "main".into(), medium: Medium::Tp1, domain: None, ip: None };
        let areas = vec![AreaDraft {
            number: 1,
            name: "house".into(),
            lines: vec![LineTreeDraft { line, devices: vec![nameless], segments: Vec::new() }],
        }];

        let result = render_project(&ProjectDraft { areas, ..ProjectDraft::default() });
        assert!(matches!(result, Err(RenderError::EmptyCatalogItem)));
    }
}
