//! Lossless authored documents, their syntax and topology validation.

mod attributes;
mod parser;
mod render;
mod render_building;
mod render_details;
mod render_net;
mod render_project;
mod render_topology;
mod security;
mod validate;

pub use parser::ParseError;
pub use render::{DraftNet, ProjectDeviceDraft, RenderError, render_single_device_project};
pub use render_building::SpaceDraft;
pub use render_details::{FunctionDraft, TopologyPart, TradeDraft};
pub use render_project::{
    AreaDraft, GroupRangeDraft, LineTreeDraft, ProjectDraft, SegmentTreeDraft, SpaceTreeDraft, TradeTreeDraft,
    render_project,
};
pub use render_topology::{LineDraft, SegmentDraft};
pub use security::{SecurityEdit, SecurityEffect};
pub use validate::{Download, ValidatedProject, ValidationError};

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use zweidraehte_proto::address::{GroupAddress, IndividualAddress};

use crate::model::{
    AttributeSpans, AuthoredGroupRange, BuildingSpace, CouplerRole, CouplerRoutingPolicy, DomainAddress,
    ExternalSender, Function, FunctionId, GroupRange, InformationSpans, IpLineConfiguration, IpServiceSecurity, Labels,
    LineTopology, Medium, Net, NetId, PathHop, ProjectDevice, ProjectDeviceId, ProjectInformation, RouterRole,
    SegmentLookup, SegmentRef, SegmentTopology, SourceSpan, Space, SpaceId, TopologyArea, TopologyError, TopologyLine,
    TopologySegment, Trade, TradeId, TradeTree,
};
use parser::parse_project;

/// Parsed desired state plus its unchanged source text.
///
/// Keeping the source is intentional: parsing and checking a project is
/// byte-for-byte lossless. Focused editor commands can later replace the
/// recorded spans without normalising unrelated comments or whitespace.
#[derive(Debug, Clone)]
pub struct AuthoredProject {
    pub(crate) source: String,
    pub(crate) project_path: Option<PathBuf>,
    /// Preferred product-editor translation for the whole project.
    /// Products which do not provide it retain their own default language.
    pub language: Option<String>,
    pub(crate) language_decl_span: Option<SourceSpan>,
    pub(crate) language_value_span: Option<SourceSpan>,
    pub nets: BTreeMap<NetId, Net>,
    pub devices: BTreeMap<ProjectDeviceId, ProjectDevice>,
    pub external_senders: BTreeMap<String, ExternalSender>,
    /// Every space of the building, whatever it is in.
    /// [`Self::building_tree`] arranges them.
    pub spaces: BTreeMap<SpaceId, Space>,
    /// The functions of all spaces.
    pub functions: BTreeMap<FunctionId, Function>,
    /// Every trade, whatever it is in. [`Self::trade_tree`] arranges them.
    pub trades: BTreeMap<TradeId, Trade>,
    /// What the project says about itself. Without a `project` block that is
    /// nothing.
    pub information: ProjectInformation,
    pub(crate) information_spans: Option<InformationSpans>,
    pub group_ranges: BTreeMap<GroupRange, AuthoredGroupRange>,
    pub(crate) areas: Vec<AuthoredArea>,
}

/// The name a topology container carries in the source, with where it
/// stands, so an editor can rename or renumber it in place.
#[derive(Debug, Clone)]
pub(crate) struct AuthoredLabel {
    pub number_span: SourceSpan,
    pub name: String,
    pub name_span: SourceSpan,
}

#[derive(Debug, Clone)]
pub(crate) struct AuthoredArea {
    pub number: u8,
    pub label: AuthoredLabel,
    /// What it says besides its name, which is in `label`.
    pub labels: Labels,
    pub attributes: AttributeSpans,
    pub span: SourceSpan,
    pub lines: Vec<AuthoredLine>,
}

#[derive(Debug, Clone)]
pub(crate) struct AuthoredLine {
    pub number: u8,
    pub label: AuthoredLabel,
    pub labels: Labels,
    pub attributes: AttributeSpans,
    /// The medium and domain of the line's main segment.
    pub medium: Medium,
    pub domain: Option<DomainAddress>,
    pub domain_span: Option<SourceSpan>,
    pub ip: Option<IpLineConfiguration>,
    /// From `medium` to the end of the last header value, before the first
    /// device or segment.
    pub header_span: SourceSpan,
    pub segments: Vec<AuthoredSegment>,
    pub span: SourceSpan,
}

/// A sub-segment of a line, behind its segment coupler.
#[derive(Debug, Clone)]
pub(crate) struct AuthoredSegment {
    pub number: u8,
    pub label: AuthoredLabel,
    pub labels: Labels,
    pub attributes: AttributeSpans,
    pub medium: Medium,
    pub domain: Option<DomainAddress>,
    pub domain_span: Option<SourceSpan>,
    /// From `medium` to the end of the domain, where there is one.
    pub header_span: SourceSpan,
    pub coupler: ProjectDeviceId,
    pub span: SourceSpan,
}

impl AuthoredProject {
    pub fn parse(source: impl Into<String>) -> Result<Self, ParseError> {
        Self::parse_at(source.into(), None)
    }

    /// Parse staged source while retaining this project's filesystem identity.
    ///
    /// Editors use this after a pure rendering operation so subsequent package
    /// resolution still points at the same project-local store. No file is
    /// read or written here.
    pub fn reparse(&self, source: impl Into<String>) -> Result<Self, ParseError> {
        Self::parse_at(source.into(), self.project_path.clone())
    }

    pub(crate) fn parse_at(source: String, path: Option<PathBuf>) -> Result<Self, ParseError> {
        parse_project(source, path)
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn project_path(&self) -> Option<&std::path::Path> {
        self.project_path.as_deref()
    }

    pub fn project_directory(&self) -> Option<&std::path::Path> {
        self.project_path.as_deref().and_then(std::path::Path::parent)
    }

    /// Project-local immutable package store.
    ///
    /// Source-only parses have no filesystem authority, so this deliberately
    /// returns `None` instead of guessing the process working directory.
    pub fn package_store_directory(&self) -> Option<PathBuf> {
        Some(Self::package_store_beside(self.project_path()?))
    }

    /// The package store of the project at `project_path`, which need not be
    /// there yet.
    pub fn package_store_beside(project_path: &std::path::Path) -> PathBuf {
        project_path.with_file_name(".zweidraehte").join("packages")
    }

    /// Return the unique authored line at an individual-address prefix.
    ///
    /// Download validation rejects duplicate area/line declarations. Before
    /// validation an ambiguous lookup deliberately returns `None` rather than
    /// selecting the first declaration and hiding a malformed topology.
    pub fn line_topology(&self, area: u8, line: u8) -> Option<LineTopology> {
        let mut areas = self.areas.iter().filter(move |candidate| candidate.number == area);
        let area = areas.next()?;
        if areas.next().is_some() {
            return None;
        }

        let mut lines = area.lines.iter().filter(move |candidate| candidate.number == line);
        let matched = lines.next()?;
        if lines.next().is_some() {
            return None;
        }

        Some(LineTopology { area: area.number, line, medium: matched.medium, domain: matched.domain, ip: matched.ip })
    }

    /// The line `device` has its KNX/IP side on: its own where that is a
    /// KNX/IP line, and for the coupler of a line (address zero on the
    /// main segment) the line above where that one is. A KNXnet/IP router
    /// sits on the line it serves and is a KNX/IP device of the line above.
    pub fn ip_line_of(&self, device: &ProjectDevice) -> Option<LineTopology> {
        let place = device.place?;
        let own = self.line_topology(place.area, place.line)?;
        if own.medium == Medium::Ip {
            return Some(own);
        }

        if !place.is_main() || device.coupler_role().is_none() {
            return None;
        }

        let above = self.parent_segment(place)?;
        self.line_topology(above.area, above.line).filter(|line| line.medium == Medium::Ip)
    }

    /// The IP Secure credentials each active device needs: its device
    /// authentication code and the password of each of its users, where
    /// its device management or tunnelling is secured. Secure routing
    /// alone needs the backbone key instead.
    pub fn ip_secure_password_users(&self) -> Vec<(ProjectDeviceId, Vec<std::num::NonZeroU8>)> {
        self.devices
            .values()
            .filter(|device| device.active)
            .filter_map(|device| {
                let ip = device.ip.as_ref()?;
                let security = ip.security.as_ref()?;
                let secured = security.device_management == IpServiceSecurity::Secure
                    || security.tunnelling == IpServiceSecurity::Secure;

                secured.then(|| (device.id.clone(), ip.password_users.clone()))
            })
            .collect()
    }

    // ========================================================================
    // Segments and the couplers between them
    // ========================================================================
    //
    // The installation is a tree of segments: the backbone (area 0, line 0)
    // at the root, each area's main line (line 0) below it, each line below
    // its area's main line, and each sub-segment below its line's main
    // segment. Every segment but the backbone is connected to its parent by
    // one coupler: a backbone coupler x.0.0, a line coupler x.y.0, or a
    // segment coupler declared on the sub-segment. The way from one segment
    // to another climbs to their common ancestor and descends again.

    /// The authored segment `at`, if the project declares it.
    pub fn segment(&self, at: SegmentRef) -> Option<SegmentTopology> {
        let area = self.unique_area(at.area)?;
        let mut lines = area.lines.iter().filter(|line| line.number == at.line);
        let line = lines.next()?;

        if lines.next().is_some() {
            return None;
        }

        if at.is_main() {
            let router = self.main_segment_router(at.area, at.line);

            return Some(SegmentTopology { at, medium: line.medium, domain: line.domain, router, ip: line.ip });
        }

        let segment = line.segments.iter().find(|segment| segment.number == at.segment)?;

        Some(SegmentTopology {
            at,
            medium: segment.medium,
            domain: segment.domain,
            router: Some(segment.coupler.clone()),
            ip: None,
        })
    }

    /// Every authored segment, main segments before their sub-segments.
    pub fn segments(&self) -> impl Iterator<Item = SegmentTopology> + '_ {
        self.areas.iter().flat_map(move |area| {
            area.lines.iter().flat_map(move |line| {
                std::iter::once(SegmentRef::main(area.number, line.number))
                    .chain(line.segments.iter().map(move |segment| SegmentRef {
                        area: area.number,
                        line: line.number,
                        segment: segment.number,
                    }))
                    .filter_map(move |at| self.segment(at))
            })
        })
    }

    /// The segment the device is on.
    pub fn segment_of_device(&self, id: &ProjectDeviceId) -> Option<SegmentRef> {
        self.devices.get(id)?.place
    }

    /// The segments `address` may be in: the one of the project device
    /// that has it; otherwise every segment of its line, else of its area's
    /// main line, else of the backbone.
    pub fn segments_at(&self, address: IndividualAddress) -> SegmentLookup {
        let device = self.devices.values().find(|device| device.address == Some(address));
        if let Some(place) = device.and_then(|device| device.place) {
            return SegmentLookup { found: true, candidates: vec![place] };
        }

        let of_line = |area: u8, line: u8| -> Vec<SegmentRef> {
            self.segments().map(|segment| segment.at).filter(|at| at.area == area && at.line == line).collect()
        };
        let (area, line) = (address.area(), address.line());
        let candidates = [of_line(area, line), of_line(area, 0), of_line(0, 0)]
            .into_iter()
            .find(|candidates| !candidates.is_empty())
            .unwrap_or_default();

        SegmentLookup { found: false, candidates }
    }

    /// The segment above `at`, if the project declares it.
    pub fn parent_segment(&self, at: SegmentRef) -> Option<SegmentRef> {
        let parent = if !at.is_main() {
            SegmentRef::main(at.area, at.line)
        } else if at.line != 0 {
            SegmentRef::main(at.area, 0)
        } else if at.area != 0 {
            SegmentRef::BACKBONE
        } else {
            return None;
        };

        self.segment(parent).map(|_| parent)
    }

    /// Whether `inner` is `outer` or below it.
    pub fn is_within(&self, inner: SegmentRef, outer: SegmentRef) -> bool {
        let mut at = Some(inner);

        while let Some(segment) = at {
            if segment == outer {
                return true;
            }

            at = self.parent_segment(segment);
        }

        false
    }

    /// Whether the project leaves open which segment of its line something
    /// at `address` is on: the line has more than one segment, and no
    /// project device has the address. Only the bus can tell then.
    pub fn segment_is_open(&self, address: IndividualAddress) -> bool {
        let lookup = self.segments_at(address);

        !lookup.found && lookup.candidates.len() > 1
    }

    /// The project device of the segment coupler at `coupler`: the router
    /// of a sub-segment of the line `interface` is in. `None` for an
    /// address the project places no such coupler at.
    pub fn segment_router_at(
        &self,
        interface: IndividualAddress,
        coupler: IndividualAddress,
    ) -> Option<ProjectDeviceId> {
        self.segments_at(interface).candidates.into_iter().find_map(|at| {
            let router = self.segment(at)?.router?;

            (self.devices.get(&router)?.address == Some(coupler)).then_some(router)
        })
    }

    /// The RF domain of the segment `at`; `None` for a segment that is not
    /// on RF or has no domain address.
    pub fn rf_domain_at(&self, at: SegmentRef) -> Option<[u8; 6]> {
        let segment = self.segment(at)?;

        match (segment.medium, segment.domain) {
            (Medium::Rf, Some(DomainAddress::Rf(domain))) => Some(domain),
            _ => None,
        }
    }

    /// The segment around `device`, if it is on one that is declared.
    pub fn segment_around(&self, device: &ProjectDevice) -> Option<SegmentTopology> {
        self.segment(device.place?)
    }

    /// The RF domain that `device` is in, if it is in one.
    pub fn rf_domain_of(&self, device: &ProjectDevice) -> Option<[u8; 6]> {
        self.rf_domain_at(device.place?)
    }

    /// The media coupler above the segment `from`: the coupler of the first
    /// segment upwards that has one, as long as the way stays on RF.
    pub fn media_coupler_above(&self, from: SegmentRef) -> Option<ProjectDeviceId> {
        let mut at = Some(from);

        while let Some(segment) = at.and_then(|at| self.segment(at)) {
            if segment.medium != Medium::Rf {
                return None;
            }

            if let Some(router) = segment.router {
                return Some(router);
            }

            at = self.parent_segment(segment.at);
        }

        None
    }

    /// The couplers a frame from `from` to `to` passes, in order: upwards
    /// out of `from`'s branch, then downwards into `to`'s. A segment the
    /// project does not declare ends its branch, and a coupler the project
    /// does not contain is left out.
    pub fn route(&self, from: SegmentRef, to: SegmentRef) -> Vec<PathHop> {
        let chain = |mut at: Option<SegmentRef>| {
            let mut chain = Vec::new();

            while let Some(segment) = at.filter(|segment| self.segment(*segment).is_some()) {
                chain.insert(0, segment);
                at = self.parent_segment(segment);
            }

            chain
        };
        let mut up = chain(Some(from));
        let mut down = chain(Some(to));

        while !up.is_empty() && !down.is_empty() && up[0] == down[0] {
            up.remove(0);
            down.remove(0);
        }

        let hop = |segment: SegmentRef, downwards: bool| {
            let router = self.segment(segment)?.router?;

            let role = if !segment.is_main() {
                RouterRole::Segment
            } else if segment.line != 0 {
                RouterRole::Line
            } else {
                RouterRole::Backbone
            };

            Some(PathHop { router, role, segment, downwards })
        };

        up.into_iter()
            .rev()
            .filter_map(|segment| hop(segment, false))
            .chain(down.into_iter().filter_map(|segment| hop(segment, true)))
            .collect()
    }

    fn unique_area(&self, number: u8) -> Option<&AuthoredArea> {
        let mut areas = self.areas.iter().filter(move |area| area.number == number);
        let area = areas.next()?;
        areas.next().is_none().then_some(area)
    }

    /// The coupler x.y.0 of a line's main segment: a backbone coupler for an
    /// area's main line, a line coupler for any other line. The backbone has
    /// none.
    fn main_segment_router(&self, area: u8, line: u8) -> Option<ProjectDeviceId> {
        if area == 0 && line == 0 {
            return None;
        }

        let address = IndividualAddress::new(area, line, 0);
        self.devices
            .values()
            .find(|device| device.address == Some(address) && device.coupler_role().is_some())
            .map(|device| device.id.clone())
    }

    /// The authored topology in source order, every area, line and
    /// sub-segment with its name, including those without devices. Devices
    /// are listed by address within their segment; a segment's coupler is
    /// named apart from its other devices.
    pub fn topology_tree(&self) -> Vec<TopologyArea> {
        let devices_at = |at: SegmentRef, except: Option<&ProjectDeviceId>| {
            self.devices_by_address(|device| device.place == Some(at) && Some(&device.id) != except)
        };

        self.areas
            .iter()
            .map(|area| TopologyArea {
                number: area.number,
                name: area.label.name.clone(),
                labels: area.labels.clone(),
                lines: area
                    .lines
                    .iter()
                    .map(|line| TopologyLine {
                        area: area.number,
                        number: line.number,
                        name: line.label.name.clone(),
                        labels: line.labels.clone(),
                        medium: line.medium,
                        domain: line.domain,
                        ip: line.ip,
                        devices: devices_at(SegmentRef::main(area.number, line.number), None),
                        segments: line
                            .segments
                            .iter()
                            .map(|segment| {
                                let at = SegmentRef { area: area.number, line: line.number, segment: segment.number };
                                TopologySegment {
                                    at,
                                    name: segment.label.name.clone(),
                                    labels: segment.labels.clone(),
                                    medium: segment.medium,
                                    domain: segment.domain,
                                    coupler: segment.coupler.clone(),
                                    devices: devices_at(at, Some(&segment.coupler)),
                                }
                            })
                            .collect(),
                    })
                    .collect(),
            })
            .collect()
    }

    /// The building in source order, every space with the devices in it.
    pub fn building_tree(&self) -> Vec<BuildingSpace> {
        self.spaces_in(None)
    }

    fn spaces_in(&self, parent: Option<&SpaceId>) -> Vec<BuildingSpace> {
        let mut spaces: Vec<&Space> = self.spaces.values().filter(|space| space.parent.as_ref() == parent).collect();
        spaces.sort_by_key(|space| space.span.start);

        spaces
            .into_iter()
            .map(|space| BuildingSpace {
                id: space.id.clone(),
                kind: space.kind,
                labels: space.labels.clone(),
                devices: self.devices_by_address(|device| device.location.as_ref() == Some(&space.id)),
                functions: self.functions_of(&space.id),
                spaces: self.spaces_in(Some(&space.id)),
            })
            .collect()
    }

    /// The functions of a space itself, in source order.
    pub fn functions_of(&self, space: &SpaceId) -> Vec<FunctionId> {
        let mut functions: Vec<&Function> =
            self.functions.values().filter(|function| function.space == *space).collect();
        functions.sort_by_key(|function| function.span.start);

        functions.into_iter().map(|function| function.id.clone()).collect()
    }

    /// The trades in source order, each with the devices in it.
    pub fn trade_tree(&self) -> Vec<TradeTree> {
        self.trades_in(None)
    }

    fn trades_in(&self, parent: Option<&TradeId>) -> Vec<TradeTree> {
        let mut trades: Vec<&Trade> = self.trades.values().filter(|trade| trade.parent.as_ref() == parent).collect();
        trades.sort_by_key(|trade| trade.span.start);

        trades
            .into_iter()
            .map(|trade| TradeTree {
                id: trade.id.clone(),
                devices: self.devices_by_address(|device| device.details.trades.contains(&trade.id)),
                trades: self.trades_in(Some(&trade.id)),
            })
            .collect()
    }

    /// The devices without a place in the building, by address: those that
    /// name none, and those that name a space the project does not have.
    pub fn devices_without_location(&self) -> Vec<ProjectDeviceId> {
        self.devices_by_address(|device| {
            device.location.as_ref().is_none_or(|location| !self.spaces.contains_key(location))
        })
    }

    /// The devices that are on no line yet.
    pub fn devices_without_line(&self) -> Vec<ProjectDeviceId> {
        self.devices_by_address(|device| device.place.is_none())
    }

    /// The first device address that is free on the line of `at`, for a device
    /// that is not its coupler. `None` where the line is full.
    pub fn free_address(&self, at: SegmentRef) -> Option<IndividualAddress> {
        let used = self.used_addresses();

        (1..=u8::MAX)
            .map(|number| IndividualAddress::new(at.area, at.line, number))
            .find(|address| !used.contains(&address.0))
    }

    /// Every individual address that something in the project has.
    pub fn used_addresses(&self) -> BTreeSet<[u8; 2]> {
        let additional = |device: &ProjectDevice| {
            let ip = device.ip.iter();
            ip.flat_map(|ip| ip.additional_individual_addresses.clone()).collect::<Vec<_>>()
        };
        let of_devices = self.devices.values().flat_map(|device| device.address.into_iter().chain(additional(device)));
        let of_senders = self.external_senders.values().map(|sender| sender.address);

        of_devices.chain(of_senders).map(|address| address.0).collect()
    }

    /// Devices without an address come last.
    fn devices_by_address(&self, wanted: impl Fn(&ProjectDevice) -> bool) -> Vec<ProjectDeviceId> {
        let mut devices: Vec<&ProjectDevice> = self.devices.values().filter(|device| wanted(device)).collect();
        devices.sort_by_key(|device| (device.address.is_none(), device.address, &device.id));
        devices.into_iter().map(|device| device.id.clone()).collect()
    }

    pub fn topology_lines(&self) -> impl Iterator<Item = LineTopology> + '_ {
        self.areas.iter().flat_map(|area| {
            area.lines.iter().map(|line| LineTopology {
                area: area.number,
                line: line.number,
                medium: line.medium,
                domain: line.domain,
                ip: line.ip,
            })
        })
    }

    /// Group addresses which need to cross a filtering coupler's boundary.
    ///
    /// This common derivation feeds both deployment fingerprints and
    /// filter-table compilation, preventing those two views of topology from
    /// drifting. See [`Self::coupled_addresses`] for what crosses.
    pub fn coupler_filter_addresses(
        &self,
        device_id: &ProjectDeviceId,
    ) -> Result<Option<BTreeSet<GroupAddress>>, TopologyError> {
        let coupler = self.devices.get(device_id).ok_or_else(|| TopologyError::UnknownDevice(device_id.clone()))?;
        if coupler.coupler_role().is_none() || coupler.routing != Some(CouplerRoutingPolicy::Filter) {
            return Ok(None);
        }

        self.coupled_addresses(device_id)
    }

    /// Group addresses that cross the boundary of the coupler `device_id`,
    /// whatever it is told to route: a net crosses when at least one active
    /// member is on each side, be it an object or a computer on a tunnel, and one that is not to be filtered crosses
    /// every coupler, whoever is linked with it.
    ///
    /// A line or backbone coupler (address zero) has its line or area on
    /// the far side; the coupler of a sub-segment has the devices of that
    /// sub-segment. `None` for a device that couples nothing.
    pub fn coupled_addresses(
        &self,
        device_id: &ProjectDeviceId,
    ) -> Result<Option<BTreeSet<GroupAddress>>, TopologyError> {
        let coupler = self.devices.get(device_id).ok_or_else(|| TopologyError::UnknownDevice(device_id.clone()))?;
        // A coupler that is on no line yet couples nothing.
        let Some(place) = coupler.place else { return Ok(None) };
        let couples_sub_segment =
            !place.is_main() && self.segment(place).is_some_and(|segment| segment.router.as_ref() == Some(device_id));

        let role = match coupler.coupler_role() {
            Some(role) => role,
            // An external sender names an address and no segment, and an
            // address does not tell a sub-segment from its line: it counts
            // as outside.
            None if couples_sub_segment => {
                let inside = |device: &ProjectDevice| device.place == Some(place);

                return Ok(Some(self.crossing_nets(coupler, inside, |_| false)));
            }
            None => return Ok(None),
        };

        let area_count = self.areas.iter().filter(|area| area.number == place.area).count();

        match area_count {
            0 => return Err(TopologyError::MissingArea { area: place.area }),
            1 => {}
            _ => return Err(TopologyError::AmbiguousArea { area: place.area }),
        }

        let line_count = self
            .areas
            .iter()
            .find(|area| area.number == place.area)
            .expect("the unique area exists")
            .lines
            .iter()
            .filter(|line| line.number == place.line)
            .count();

        match line_count {
            0 => return Err(TopologyError::MissingLine { area: place.area, line: place.line }),
            1 => {}
            _ => return Err(TopologyError::AmbiguousLine { area: place.area, line: place.line }),
        }

        let on_secondary_side = |area: u8, line: u8| match role {
            CouplerRole::Line => (area, line) == (place.area, place.line),
            CouplerRole::Backbone => area == place.area,
        };

        Ok(Some(self.crossing_nets(
            coupler,
            |device| device.place.is_some_and(|at| on_secondary_side(at.area, at.line)),
            |sender| on_secondary_side(sender.address.area(), sender.address.line()),
        )))
    }

    /// Whether couplers pass `net` on without regard to who is linked with it,
    /// because it says so itself or because its middle or main group does.
    pub fn is_unfiltered(&self, net: &Net) -> bool {
        net.unfiltered || self.unfiltered_group_of(net.address).is_some()
    }

    /// The outermost group that makes `address` unfiltered.
    pub fn unfiltered_group_of(&self, address: GroupAddress) -> Option<GroupRange> {
        let main = GroupRange::new(address.main_group(), None);
        let middle = GroupRange::new(address.main_group(), Some(address.middle_group()));

        [main, middle].into_iter().flatten().find(|range| self.is_range_unfiltered(*range))
    }

    /// Whether `range` itself is declared unfiltered.
    pub fn is_range_unfiltered(&self, range: GroupRange) -> bool {
        self.group_ranges.get(&range).is_some_and(|declared| declared.unfiltered)
    }

    /// The addresses of the unfiltered nets and of those with an active
    /// member on each side of `coupler`, the far side told apart by
    /// `device_beyond` and `sender_beyond`. The coupler itself is on neither.
    fn crossing_nets(
        &self,
        coupler: &ProjectDevice,
        device_beyond: impl Fn(&ProjectDevice) -> bool,
        sender_beyond: impl Fn(&ExternalSender) -> bool,
    ) -> BTreeSet<GroupAddress> {
        let mut filtered = BTreeSet::new();

        for net in self.nets.values() {
            let mut secondary_member = false;
            let mut primary_member = false;

            // A device on a line counts before it has an address, so that the
            // coupler need not be loaded again once it gets one.
            let on_a_line = |device: &&ProjectDevice| device.active && device.place.is_some();
            for device in self.devices.values().filter(on_a_line).filter(|device| device.id != coupler.id) {
                // A computer on a tunnel hears of a net through the couplers in
                // between, as an object does.
                let is_member = device
                    .objects
                    .values()
                    .any(|object| object.memberships.iter().any(|membership| membership.net == net.id))
                    || device.interface_nets().any(|used| *used == net.id);
                if !is_member {
                    continue;
                }

                if device_beyond(device) {
                    secondary_member = true;
                } else {
                    primary_member = true;
                }
            }

            for sender in self.external_senders.values().filter(|sender| sender.nets.contains(&net.id)) {
                if sender_beyond(sender) {
                    secondary_member = true;
                } else {
                    primary_member = true;
                }
            }

            if (secondary_member && primary_member) || self.is_unfiltered(net) {
                filtered.insert(net.address);
            }
        }

        filtered
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A device declaration for `address`, with a routing policy for a
    /// coupler at device address 0.
    fn device(keyword: &str, id: &str, address: &str) -> String {
        let routing = if address.ends_with(".0") { " routing route_all" } else { "" };

        format!(
            "{keyword} {id} {{ product package:\"sha256:{zero}\" catalog_item \"M-00FA_H-1_P-1_CI-1\" address {address}{routing} }}\n",
            zero = "0".repeat(64)
        )
    }

    /// Backbone 0.0 on IP; area 1 with its main line, line 1 (with an RF
    /// sub-segment behind a media coupler) and line 2.
    fn topology() -> AuthoredProject {
        let source = [
            "area 0 backbone { line 0 ip { medium ip domain \"224.0.23.12\" } }\n".to_owned(),
            "area 1 house {\n".into(),
            format!("line 0 main {{ medium tp1 {} }}\n", device("device", "router", "1.0.0")),
            format!(
                "line 1 ground {{ medium tp1 {} {} segment 1 garden {{ medium rf domain \"00:FA:12:34:56:78\" {} {} }} }}\n",
                device("device", "line_coupler", "1.1.0"),
                device("device", "switch", "1.1.10"),
                device("coupler", "media_coupler", "1.1.200"),
                device("device", "light", "1.1.201"),
            ),
            format!("line 2 first {{ medium tp1 {} {} }}\n", device("device", "coupler_2", "1.2.0"), device("device", "dimmer", "1.2.5")),
            "}\n".into(),
        ]
        .concat();
        AuthoredProject::parse(source).expect("topology parses")
    }

    fn id(name: &str) -> ProjectDeviceId {
        name.parse().expect("test identifier")
    }

    #[test]
    fn the_topology_tree_names_every_container_and_its_devices() {
        // A line without devices, last in area 1, is part of the tree all
        // the same.
        let source = topology().source().to_owned();
        let closed = source.strip_suffix("}\n").expect("area 1 closes the source");
        let project = AuthoredProject::parse(format!("{closed}line 3 attic {{ medium tp1 }}\n}}\n"))
            .expect("an empty line parses");
        let tree = project.topology_tree();

        let names: Vec<_> = tree.iter().map(|area| (area.number, area.name.as_str())).collect();

        assert_eq!(names, [(0, "backbone"), (1, "house")]);

        let lines: Vec<_> = tree[1].lines.iter().map(|line| (line.number, line.name.as_str(), line.medium)).collect();

        assert_eq!(lines, [
            (0, "main", Medium::Tp1),
            (1, "ground", Medium::Tp1),
            (2, "first", Medium::Tp1),
            (3, "attic", Medium::Tp1)
        ]);
        assert!(tree[1].lines[3].devices.is_empty(), "the empty line is listed");
        assert_eq!(tree[0].lines[0].domain, Some(DomainAddress::Ip([224, 0, 23, 12])));

        let ground = &tree[1].lines[1];
        assert_eq!(ground.devices, [id("line_coupler"), id("switch")]);

        let garden = &ground.segments[0];
        assert_eq!((garden.at.segment, garden.name.as_str(), garden.medium), (1, "garden", Medium::Rf));
        assert_eq!(garden.coupler, id("media_coupler"));
        assert_eq!(garden.devices, [id("light")], "the coupler is named apart");
    }

    #[test]
    fn segments_carry_their_medium_domain_and_router() {
        let project = topology();
        let garden = SegmentRef { area: 1, line: 1, segment: 1 };
        let segment = project.segment(garden).expect("the sub-segment is declared");

        assert_eq!(segment.medium, Medium::Rf);
        assert_eq!(segment.domain, Some(DomainAddress::Rf([0x00, 0xFA, 0x12, 0x34, 0x56, 0x78])));
        assert_eq!(segment.router, Some(id("media_coupler")));
        assert_eq!(
            project.segment(SegmentRef::main(1, 1)).and_then(|segment| segment.router),
            Some(id("line_coupler"))
        );
        assert_eq!(project.segment(SegmentRef::BACKBONE).and_then(|segment| segment.router), None);
        assert_eq!(project.segment_of_device(&id("light")), Some(garden));
        assert_eq!(project.devices[&id("light")].medium, Some(Medium::Rf));
        assert_eq!(project.segments().count(), 5);
    }

    #[test]
    fn an_address_without_a_device_may_be_in_any_segment_of_its_line() {
        let project = topology();
        let known = project.segments_at(IndividualAddress::new(1, 1, 201));
        assert_eq!(known, SegmentLookup { found: true, candidates: vec![SegmentRef { area: 1, line: 1, segment: 1 }] });

        let unknown = project.segments_at(IndividualAddress::new(1, 1, 99));
        assert!(!unknown.found);
        assert_eq!(unknown.candidates, [SegmentRef::main(1, 1), SegmentRef { area: 1, line: 1, segment: 1 }]);

        // No line 1.5: the area's main line; no area 7: the backbone.
        assert_eq!(project.segments_at(IndividualAddress::new(1, 5, 1)).candidates, [SegmentRef::main(1, 0)]);
        assert_eq!(project.segments_at(IndividualAddress::new(7, 1, 1)).candidates, [SegmentRef::BACKBONE]);
    }

    #[test]
    fn a_route_climbs_to_the_common_segment_and_descends_again() {
        let project = topology();
        let garden = SegmentRef { area: 1, line: 1, segment: 1 };
        let hops = |from, to| {
            project
                .route(from, to)
                .into_iter()
                .map(|hop| (hop.router.as_str().to_owned(), hop.role, hop.downwards))
                .collect::<Vec<_>>()
        };

        assert!(project.route(garden, garden).is_empty());

        // From the line into its RF sub-segment.
        assert_eq!(hops(SegmentRef::main(1, 1), garden), [("media_coupler".into(), RouterRole::Segment, true)]);

        // From the backbone: area router, line coupler, media coupler.
        assert_eq!(hops(SegmentRef::BACKBONE, garden), [
            ("router".into(), RouterRole::Backbone, true),
            ("line_coupler".into(), RouterRole::Line, true),
            ("media_coupler".into(), RouterRole::Segment, true),
        ]);

        // From line 2 up to the area's main line and down into line 1.
        assert_eq!(hops(SegmentRef::main(1, 2), SegmentRef::main(1, 1)), [
            ("coupler_2".into(), RouterRole::Line, false),
            ("line_coupler".into(), RouterRole::Line, true),
        ]);
        assert_eq!(project.parent_segment(garden), Some(SegmentRef::main(1, 1)));
        assert_eq!(project.parent_segment(SegmentRef::main(1, 0)), Some(SegmentRef::BACKBONE));
        assert_eq!(project.parent_segment(SegmentRef::BACKBONE), None);
    }

    #[test]
    fn a_pl110_segment_takes_a_domain_number() {
        let source =
            format!("area 1 a {{ line 1 l {{ medium pl110 domain \"AB\" {} }} }}", device("device", "d", "1.1.1"));
        let project = AuthoredProject::parse(source.clone()).expect("PL110 line parses");

        assert_eq!(
            project.segment(SegmentRef::main(1, 1)).and_then(|segment| segment.domain),
            Some(DomainAddress::Pl(0xAB))
        );
        assert!(AuthoredProject::parse(source.replace("\"AB\"", "\"12AB\"")).is_err());
    }

    #[test]
    fn package_store_directory_requires_an_authored_project_path() {
        let source = concat!(
            "area 1 a { line 1 l { medium tp1 device d { ",
            "product package:\"sha256:0000000000000000000000000000000000000000000000000000000000000000\" ",
            "catalog_item \"M-00FA_H-1_P-1_CI-1\" address 1.1.1 } } }",
        );
        let source_only = AuthoredProject::parse(source).expect("source parses");
        assert_eq!(source_only.package_store_directory(), None);

        let authored = AuthoredProject::parse_at(source.to_owned(), Some(PathBuf::from("bench/project.knx")))
            .expect("path-backed source parses");
        assert_eq!(authored.package_store_directory(), Some(PathBuf::from("bench/.zweidraehte/packages")));
    }

    #[test]
    fn reparsing_staged_source_preserves_the_project_path_without_writing() {
        let source = concat!(
            "area 1 a { line 1 l { medium tp1 device d { ",
            "product package:\"sha256:0000000000000000000000000000000000000000000000000000000000000000\" ",
            "catalog_item \"M-00FA_H-1_P-1_CI-1\" address 1.1.1 } } }",
        );
        let authored = AuthoredProject::parse_at(source.to_owned(), Some(PathBuf::from("bench/project.knx")))
            .expect("path-backed source parses");
        let staged_source = source.replace("address 1.1.1", "address 1.1.2");

        let staged = authored.reparse(staged_source.clone()).expect("staged source reparses");

        assert_eq!(staged.source(), staged_source);
        assert_eq!(staged.project_path(), Some(std::path::Path::new("bench/project.knx")));
        assert_eq!(staged.package_store_directory(), authored.package_store_directory());

        let source_only = AuthoredProject::parse(source).expect("source-only project parses");
        assert_eq!(source_only.reparse(staged_source).expect("source reparses").project_path(), None);
    }

    #[test]
    fn a_sub_segments_coupler_passes_what_its_segment_shares_with_the_rest() {
        let device = |keyword: &str, id: &str, address: &str, net: &str| {
            format!(
                "{keyword} {id} {{ product package:\"sha256:{zero}\" catalog_item \"M-00FA_H-1_P-1_CI-1\" address {address} object 1 {{ on {net} }} }}\n",
                zero = "0".repeat(64)
            )
        };
        let source = [
            "ga shared = 1/0/1\nnet shared : 1.001 { security plain }\n".to_owned(),
            "ga inner = 1/0/2\nnet inner : 1.001 { security plain }\n".into(),
            "area 1 house { line 1 ground { medium tp1\n".into(),
            device("device", "switch", "1.1.10", "shared"),
            "segment 1 garden { medium rf domain \"00:FA:12:34:56:78\"\n".into(),
            device("coupler", "media_coupler", "1.1.200", "inner"),
            device("device", "light", "1.1.201", "shared"),
            device("device", "lamp", "1.1.202", "inner"),
            "} } }\n".into(),
        ]
        .concat();
        let project = AuthoredProject::parse(source).expect("project parses");

        // Only `shared` has a member on each side; the coupler's own link
        // counts for neither side.
        assert_eq!(
            project.coupled_addresses(&id("media_coupler")).expect("known device"),
            Some(BTreeSet::from([GroupAddress::from_three_level(1, 0, 1)]))
        );

        // A device that couples nothing passes nothing.
        assert_eq!(project.coupled_addresses(&id("light")).expect("known device"), None);
    }

    #[test]
    fn a_tunnel_takes_part_in_a_net_once_it_has_an_address() {
        let with = |addresses: &str| {
            let source = topology()
                .source()
                .replacen(
                    "area 0",
                    "ga light = 1/0/1\nga wind = 1/0/2\nnet light { security plain }\nnet wind { security plain }\narea 0",
                    1,
                )
                .replacen("address 1.1.10", "address 1.1.10 object 1 { on light } object 2 { on wind }", 1)
                .replacen(
                    "address 1.2.5",
                    &format!("address 1.2.5 {addresses} bus_interface 0 {{ on light }} bus_interface 1 {{ on wind }}"),
                    1,
                );
            let project = AuthoredProject::parse(source).expect("project parses");

            project.coupled_addresses(&id("coupler_2")).expect("known device").expect("it is a coupler")
        };
        let address = |sub| GroupAddress::from_three_level(1, 0, sub);

        assert_eq!(with(""), BTreeSet::from([address(1)]));
        assert_eq!(
            with("ip_assignment dhcp multicast_ttl 16 friendly_name \"Tunnel\" additional_address 1.2.6"),
            BTreeSet::from([address(1), address(2)])
        );
    }

    #[test]
    fn an_unfiltered_address_crosses_every_coupler() {
        let source = topology().source().replacen(
            "area 0",
            r#"group_range 2 "Central" { unfiltered true }
group_range 3/1 { unfiltered true }
ga all_off = 1/0/1
ga light = 1/0/2
ga storm = 2/3/4
ga scene = 3/1/1
ga blind = 3/2/1
net all_off { central true unfiltered true security plain }
net light { central true security plain }
net storm { security plain }
net scene { security plain }
net blind { security plain }
area 0"#,
            1,
        );
        let project = AuthoredProject::parse(source).expect("project parses");
        let address = GroupAddress::from_three_level;
        let unfiltered = BTreeSet::from([address(1, 0, 1), address(2, 3, 4), address(3, 1, 1)]);

        // Nothing is linked with any of them. The ones that pass do so
        // because of themselves, their main group or their middle group, and
        // on couplers of every kind.
        for coupler in ["router", "line_coupler", "media_coupler", "coupler_2"] {
            assert_eq!(project.coupled_addresses(&id(coupler)).expect("known device"), Some(unfiltered.clone()));
        }

        // They do not make a coupler of a device that is none.
        assert_eq!(project.coupled_addresses(&id("light")).expect("known device"), None);
        // One that is told to pass everything has no filter table to put them in.
        assert_eq!(project.coupler_filter_addresses(&id("line_coupler")).expect("known device"), None);

        assert_eq!(project.unfiltered_group_of(address(2, 3, 4)), GroupRange::new(2, None));
        assert_eq!(project.unfiltered_group_of(address(3, 1, 1)), GroupRange::new(3, Some(1)));
        assert_eq!(project.unfiltered_group_of(address(1, 0, 1)), None);
    }
}
