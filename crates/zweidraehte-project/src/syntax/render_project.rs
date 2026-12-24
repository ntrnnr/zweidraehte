//! A complete project in one go, for an import.
//!
//! The other renderers change a project one thing at a time and leave the rest
//! of its source alone. Each of them needs the parsed result of the one
//! before, which takes too long for a project with a thousand addresses.

use std::fmt::Write as _;

use super::attributes::Written;
use super::render::{
    DeviceKeyword, DraftNet, ProjectDeviceDraft, RenderError, quote, render_declaration, render_nets, validate_device,
};
use super::render_building::SpaceDraft;
use super::render_details::{FunctionDraft, TradeDraft, render_function, render_information, render_trade};
use super::render_topology::{LineDraft, SegmentDraft, container_name};
use crate::model::AttributeKeyword;
use crate::{GroupRange, Labels, ProjectInformation};

/// Everything a project says. What refers to something else does so by its
/// identifier; whether that is there is checked when the result is parsed and
/// validated.
#[derive(Debug, Clone, Default)]
pub struct ProjectDraft {
    /// Comment lines at the top of the file.
    pub heading: Vec<String>,
    pub information: ProjectInformation,
    pub ranges: Vec<GroupRangeDraft>,
    pub nets: Vec<DraftNet>,
    pub spaces: Vec<SpaceTreeDraft>,
    pub trades: Vec<TradeTreeDraft>,
    pub areas: Vec<AreaDraft>,
    /// The devices that are on no line yet.
    pub unplaced: Vec<ProjectDeviceDraft>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRangeDraft {
    pub range: GroupRange,
    pub name: Option<String>,
    pub description: Option<String>,
    pub comment: Option<String>,
    pub unfiltered: bool,
}

impl GroupRangeDraft {
    /// What is said in the braces behind the name.
    pub(super) fn written(&self) -> Written {
        Written::default()
            .text(AttributeKeyword::Description, self.description.as_deref())
            .text(AttributeKeyword::Comment, self.comment.as_deref())
            .switch(AttributeKeyword::Unfiltered, self.unfiltered)
    }

    /// What follows the range in its declaration. One that says nothing is not
    /// declared.
    pub(super) fn says(&self) -> Option<String> {
        let body = self.written();
        let body = (!body.is_empty()).then(|| format!("{{ {} }}", body.declarations().join(" ")));
        let says: Vec<_> = self.name.as_deref().map(quote).into_iter().chain(body).collect();

        (!says.is_empty()).then(|| says.join(" "))
    }
}

/// A trade with the trades in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TradeTreeDraft {
    pub trade: TradeDraft,
    pub trades: Vec<TradeTreeDraft>,
}

/// A space with its functions and the spaces in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceTreeDraft {
    pub space: SpaceDraft,
    pub functions: Vec<FunctionDraft>,
    pub spaces: Vec<SpaceTreeDraft>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AreaDraft {
    pub number: u8,
    pub name: String,
    /// What is said of it besides its name, as with the lines and segments.
    pub labels: Labels,
    pub lines: Vec<LineTreeDraft>,
}

/// A line with what is on it.
#[derive(Debug, Clone, PartialEq)]
pub struct LineTreeDraft {
    pub line: LineDraft,
    pub labels: Labels,
    /// The devices of its main segment.
    pub devices: Vec<ProjectDeviceDraft>,
    pub segments: Vec<SegmentTreeDraft>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SegmentTreeDraft {
    pub segment: SegmentDraft,
    pub labels: Labels,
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

    let information = render_information(&draft.information);
    if !information.is_empty() {
        output.push_str(&information);
        output.push('\n');
    }

    let mut ranges = draft.ranges.iter().filter_map(|range| Some((range.range, range.says()?))).peekable();
    let has_ranges = ranges.peek().is_some();
    for (range, says) in ranges {
        writeln!(output, "group_range {range} {says}").expect("String writes cannot fail");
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

    for trade in &draft.trades {
        output.push_str(&render_trade_tree(trade, ""));
    }
    if !draft.trades.is_empty() {
        output.push('\n');
    }

    for area in &draft.areas {
        render_area(&mut output, area)?;
    }
    render_devices(&mut output, &draft.unplaced, "")?;

    Ok(output)
}

fn render_trade_tree(draft: &TradeTreeDraft, prefix: &str) -> String {
    let nested = format!("{prefix}{STEP}");
    let inner: String = draft.trades.iter().map(|trade| render_trade_tree(trade, &nested)).collect();

    render_trade(&draft.trade, prefix, STEP, &inner)
}

fn render_space(output: &mut String, draft: &SpaceTreeDraft, prefix: &str) {
    let nested = format!("{prefix}{STEP}");

    writeln!(output, "{prefix}space {} {} {{", draft.space.kind.as_str(), draft.space.id)
        .expect("String writes cannot fail");
    for declaration in Written::space(&draft.space.labels, &draft.space.details).declarations() {
        writeln!(output, "{nested}{declaration}").expect("String writes cannot fail");
    }
    for function in &draft.functions {
        output.push_str(&render_function(function, &nested, STEP));
    }
    for space in &draft.spaces {
        render_space(output, space, &nested);
    }
    writeln!(output, "{prefix}}}").expect("String writes cannot fail");
}

fn render_area(output: &mut String, area: &AreaDraft) -> Result<(), RenderError> {
    writeln!(output, "area {} {} {{", area.number, container_name(&area.name)).expect("String writes cannot fail");

    for declaration in Written::notes(&area.labels).declarations() {
        writeln!(output, "{STEP}{declaration}").expect("String writes cannot fail");
    }

    for LineTreeDraft { line, labels, devices, segments } in &area.lines {
        line.validate()?;
        writeln!(output, "{STEP}line {} {} {{", line.number, container_name(&line.name))
            .expect("String writes cannot fail");

        let nested = STEP.repeat(2);
        for declaration in Written::notes(labels).declarations().into_iter().chain(line.header()) {
            writeln!(output, "{nested}{declaration}").expect("String writes cannot fail");
        }
        render_devices(output, devices, &nested)?;

        for SegmentTreeDraft { segment, labels, coupler, devices } in segments {
            segment.validate()?;
            validate_device(coupler)?;
            writeln!(output, "\n{nested}segment {} {} {{", segment.number, container_name(&segment.name))
                .expect("String writes cannot fail");

            let inner = STEP.repeat(3);
            for declaration in Written::notes(labels).declarations().into_iter().chain(segment.header()) {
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
    use std::collections::BTreeMap;

    use zweidraehte_proto::address::{GroupAddress, IndividualAddress};

    use super::*;
    use crate::{
        AuthoredProject, BusInterface, Completion, DeviceDetails, FunctionId, FunctionPoint, GroupAddressStyle, Labels,
        Medium, NetId, NetSecurityPolicy, ObjectTexts, ProductReference, ProjectDeviceId, ProjectObjectConfiguration,
        ProjectPackageId, SegmentRef, SourceSpan, SpaceDetails, SpaceId, SpaceKind, Task, TradeId,
    };

    fn device(id: &str, address: IndividualAddress) -> ProjectDeviceDraft {
        ProjectDeviceDraft {
            id: ProjectDeviceId::new(id).expect("literal is an identifier"),
            labels: Labels { name: Some(format!("The {id}")), ..Labels::default() },
            details: Default::default(),
            location: Some(SpaceId::new("hall").expect("literal is an identifier")),
            active: true,
            product: ProductReference::Package {
                package: ProjectPackageId::from_bytes([0xaa; 32]),
                catalog_item: "item".into(),
            },
            place: Some(SegmentRef::main(address.area(), address.line())),
            address: Some(address),
            medium: Some(Medium::Tp1),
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
            inactive_objects: Default::default(),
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
                details: Default::default(),
            },
            functions: Vec::new(),
            spaces,
        };
        let draft = ProjectDraft {
            heading: vec!["Imported\nfrom a file".into()],
            information: ProjectInformation::default(),
            trades: Vec::new(),
            ranges: vec![
                GroupRangeDraft {
                    range: GroupRange::new(1, None).expect("a range"),
                    name: Some("\"Lights\"".into()),
                    description: None,
                    comment: None,
                    unfiltered: false,
                },
                GroupRangeDraft {
                    range: GroupRange::new(1, Some(2)).expect("a range"),
                    name: None,
                    description: None,
                    comment: None,
                    unfiltered: true,
                },
                GroupRangeDraft {
                    range: GroupRange::new(3, None).expect("a range"),
                    name: None,
                    description: None,
                    comment: None,
                    unfiltered: false,
                },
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
                labels: Labels::default(),
                lines: vec![LineTreeDraft {
                    labels: Labels::default(),
                    line: LineDraft { number: 1, name: "main".into(), medium: Medium::Tp1, domain: None, ip: None },
                    devices: vec![device("button", IndividualAddress::new(1, 1, 10))],
                    segments: vec![SegmentTreeDraft {
                        labels: Labels::default(),
                        segment: SegmentDraft { number: 2, name: "Attic".into(), medium: Medium::Tp1, domain: None },
                        coupler: device("coupler", IndividualAddress::new(1, 1, 64)),
                        devices: vec![device("lamp", IndividualAddress::new(1, 1, 65))],
                    }],
                }],
            }],
            unplaced: vec![ProjectDeviceDraft {
                place: None,
                address: None,
                medium: None,
                ..device("spare", IndividualAddress::new(1, 1, 99))
            }],
        };

        let source = render_project(&draft).expect("the draft is complete");
        let project = AuthoredProject::parse(source.clone()).expect("the project is in its own grammar");

        assert!(source.starts_with("# Imported\n# from a file\n\n"));
        let ranges: Vec<_> =
            project.group_ranges.values().map(|range| (range.name.as_deref(), range.unfiltered)).collect();
        assert_eq!(ranges, [(Some("\"Lights\""), false), (None, true)], "the one that says nothing is left out");
        assert!(project.nets.values().all(|net| net.central));
        assert_eq!(project.building_tree()[0].spaces[0].devices.len(), 4);
        assert_eq!(project.devices_without_line().len(), 1);

        let lamp = &project.devices[&ProjectDeviceId::new("lamp").expect("literal is an identifier")];
        let place = SegmentRef { area: 1, line: 1, segment: 2 };
        assert_eq!(lamp.place, Some(place));
        assert_eq!(
            project.segment(place).and_then(|segment| segment.router).as_ref().map(|id| id.as_str()),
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
            labels: Labels::default(),
            lines: vec![LineTreeDraft {
                labels: Labels::default(),
                line,
                devices: vec![nameless],
                segments: Vec::new(),
            }],
        }];

        let result = render_project(&ProjectDraft { areas, ..ProjectDraft::default() });
        assert!(matches!(result, Err(RenderError::EmptyCatalogItem)));
    }

    #[test]
    fn everything_for_the_reader_survives_the_way_through_the_source() {
        let labels = |name: &str| Labels {
            name: Some(name.into()),
            description: Some("d".into()),
            comment: Some("a\nb".into()),
            completion: Completion::Accepted,
        };
        let plain = |name: &str| Labels { completion: Completion::Undefined, ..labels(name) };
        let notes = || Labels { name: None, ..labels("") };
        let net = |name: &str| NetId::new(name).expect("literal is an identifier");
        let trade = |name: &str| TradeId::new(name).expect("literal is an identifier");

        let information = ProjectInformation {
            labels: labels("House"),
            number: Some("7".into()),
            contract: Some("C".into()),
            start: Some("2026-01-02".into()),
            end: Some("2026-12-24T10:00:00Z".into()),
            group_address_style: GroupAddressStyle::TwoLevel,
            tasks: vec![Task { text: "Paint".into(), is_done: true, about: Some("Hall".into()) }],
        };
        let range = GroupRangeDraft {
            range: GroupRange::new(1, None).expect("a range"),
            name: None,
            description: Some("Lights".into()),
            comment: Some("c".into()),
            unfiltered: true,
        };
        let space = SpaceDraft {
            id: SpaceId::new("hall").expect("literal is an identifier"),
            kind: SpaceKind::Room,
            labels: labels("Hall"),
            details: SpaceDetails {
                number: Some("0.1".into()),
                usage: Some("tag:hall".into()),
                default_line: Some((1, 1)),
            },
        };
        let function = FunctionDraft {
            id: FunctionId::new("lamp").expect("literal is an identifier"),
            kind: "FT-1".into(),
            labels: labels("Lamp"),
            number: Some("1".into()),
            points: vec![FunctionPoint {
                net: net("light"),
                role: Some("SwitchOnOff".into()),
                name: Some("On".into()),
            }],
        };
        let trades = vec![TradeTreeDraft {
            trade: TradeDraft { id: trade("electric"), labels: labels("Electric"), number: Some("2".into()) },
            trades: vec![TradeTreeDraft {
                trade: TradeDraft { id: trade("light"), labels: Labels::default(), number: None },
                trades: Vec::new(),
            }],
        }];

        let mut button = device("button", IndividualAddress::new(1, 1, 10));
        button.labels = labels("Button");
        button.details = DeviceDetails {
            installation_hints: Some("Behind the door".into()),
            is_broken: true,
            trades: vec![trade("light"), trade("electric")],
            interfaces: BTreeMap::from([(0, BusInterface { labels: plain("USB"), nets: vec![net("light")] })]),
            address_labels: BTreeMap::new(),
        };
        let texts = ObjectTexts {
            name: Some("Key".into()),
            function: Some("Switch".into()),
            description: Some("left".into()),
            dpt: Some("1.001".into()),
        };
        button.objects.insert(1, ProjectObjectConfiguration {
            com_object: 1,
            texts: texts.clone(),
            memberships: Vec::new(),
            flags: Default::default(),
            span: SourceSpan { start: 0, end: 0 },
        });
        let hidden = "M-00FA_A-1_O-1_R-2".to_owned();
        button.inactive_objects.insert(hidden.clone(), button.objects[&1].clone().into());
        let line = LineDraft { number: 1, name: "main".into(), medium: Medium::Tp1, domain: None, ip: None };

        let draft = ProjectDraft {
            information: information.clone(),
            ranges: vec![range.clone()],
            nets: vec![DraftNet {
                id: net("light"),
                labels: plain("Light"),
                address: GroupAddress::from_three_level(1, 2, 3),
                dpt: None,
                central: false,
                unfiltered: false,
                security: NetSecurityPolicy::Automatic,
            }],
            spaces: vec![SpaceTreeDraft {
                space: space.clone(),
                functions: vec![function.clone()],
                spaces: Vec::new(),
            }],
            trades,
            areas: vec![AreaDraft {
                number: 1,
                name: "Ground".into(),
                labels: notes(),
                lines: vec![LineTreeDraft {
                    line,
                    labels: notes(),
                    devices: vec![button.clone()],
                    segments: vec![SegmentTreeDraft {
                        segment: SegmentDraft { number: 1, name: "Attic".into(), medium: Medium::Tp1, domain: None },
                        labels: notes(),
                        coupler: device("coupler", IndividualAddress::new(1, 1, 64)),
                        devices: Vec::new(),
                    }],
                }],
            }],
            ..ProjectDraft::default()
        };

        let source = render_project(&draft).expect("the draft is complete");
        let project = AuthoredProject::parse(source.clone()).unwrap_or_else(|error| panic!("{error}\n{source}"));

        assert_eq!(project.information, information);
        assert_eq!(project.group_range_draft(range.range), range);
        let hall = &project.spaces[&space.id];
        assert_eq!((&hall.labels, &hall.details), (&space.labels, &space.details));
        assert_eq!(FunctionDraft::from(&project.functions[&function.id]), function);
        assert_eq!(project.trades[&trade("light")].parent, Some(trade("electric")));
        assert_eq!(project.trades[&trade("electric")].number.as_deref(), Some("2"));
        let tree = project.topology_tree();
        let line = &tree[0].lines[0];
        assert_eq!([&tree[0].labels, &line.labels, &line.segments[0].labels], [&notes(), &notes(), &notes()]);
        let read = &project.devices[&button.id];
        assert_eq!((&read.labels, &read.details), (&button.labels, &button.details));
        assert_eq!(read.objects[&1].texts, texts);
        assert_eq!(read.inactive_objects[&hidden].texts, texts);

        // Off the net, the object still has its texts to say.
        assert!(project.validate_download().is_ok());
    }
}
