//! A new project from a `.knxproj`.
//!
//! ```mermaid
//! flowchart LR
//!     file[.knxproj] --> reader[installation]
//!     file --> packages[product packages] --> store[package store]
//!     reader --> draft[project draft]
//!     store --> settings[settings of each device] --> draft
//!     draft --> source[project.knx]
//!     reader --> keys[keys.toml]
//!     reader --> remains[ets/]
//!     reader --> loads[what is loaded] --> state[.zweidraehte/]
//! ```
//!
//! The two formats do not say the same things. What the file has and the
//! project cannot say is in the [`ImportReport`], and nothing is left out
//! without a word there. What only ETS has a use for is kept beside the project,
//! for the way back.
//!
//! The parameters of a device are not copied one by one: they are given to
//! its product, and the project says what then differs from the defaults.
//! That way a project never has a value that its own editor would not have
//! written.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use zweidraehte_ets_files::archive::{EtsProject, EtsProjectError, KnxprojArchive, PackageCatalogLeaf, PackageStore};
use zweidraehte_ets_files::installation::{
    EtsConnection, EtsDevice, EtsFunction, EtsGroupRange, EtsInstallation, EtsInterface, EtsLabels, EtsLine,
    EtsSegment, EtsSpace, EtsTrade,
};
use zweidraehte_ets_files::product::SelectedProduct;
use zweidraehte_ets_files::runtime::configuration::ProductDptReferences;
use zweidraehte_ets_files::schema::CouplerCapability;
use zweidraehte_project::{
    AreaDraft, AuthoredProject, BusInterface, Completion, CouplerRoutingPolicy, DataSecureMode, DeviceDetails,
    DiagnosticLevel, DomainAddress, DraftNet, FunctionDraft, FunctionId, FunctionPoint, GroupAddressStyle, GroupRange,
    GroupRangeDraft, InactiveObject, IpAssignment, IpLineConfiguration, IpServiceSecurity, Labels, LineDraft,
    LineTreeDraft, Medium, MembershipRole, NetId, NetSecurityPolicy, ObjectMembership, ProductReference,
    ProjectDeviceDraft, ProjectDeviceId, ProjectDeviceRf, ProjectDraft, ProjectInformation, ProjectInstallationId,
    ProjectPackageId, ProjectStore, SegmentDraft, SegmentRef, SegmentTreeDraft, SpaceDetails, SpaceDraft, SpaceId,
    SpaceKind, SpaceTreeDraft, Task, TradeDraft, TradeId, TradeTreeDraft, render_project,
};
use zweidraehte_proto::address::{GroupAddress, IndividualAddress};

use crate::catalog::check_medium;
use crate::ets_rest::{DeviceRemains, EtsRemains};
use crate::identifier::identifier_for;
use crate::ip::{assign_users, first_configuration, ip_side};
use crate::project::NO_SPAN;
use crate::{Error, Result, error_message};

mod keys;
mod product;
mod programming;
mod report;
#[cfg(test)]
pub(crate) mod tests;

pub use report::{ImportNote, ImportReport, IpProblem, ParameterProblem};

/// Make the project `target` from the `.knxproj` at `file`.
///
/// `installation` is the number of the one to take where the file holds
/// several, and the first one without it. `target` must not exist, and
/// neither may the keys of a project beside it. The products go into its
/// package store first; a failure after that leaves them there, where a second
/// attempt finds them.
///
/// `master_data` is the document that the status of the project is calculated
/// with later. What ETS has loaded is compared with it. Without one it is the
/// newest that is known.
///
/// This reads every product, which takes seconds for a large project.
pub fn import_ets_project(
    file: &Path,
    password: Option<&str>,
    installation: Option<u8>,
    target: &Path,
    master_data: Option<&Path>,
) -> Result<ImportReport> {
    let mut files = ProjectStore::input_files(target).chain([EtsRemains::directory(target)]);
    let existing = files.find(|path| path.exists());
    if let Some(path) = existing {
        return Err(Error::ProjectExists(path));
    }

    let archive = KnxprojArchive::open(file).map_err(EtsProjectError::from)?;
    let project = archive.read_project(password)?;
    let source = project
        .installations
        .iter()
        .find(|candidate| installation.is_none_or(|number| candidate.number == number))
        .ok_or(Error::NoInstallation(installation))?;

    let packages = PackageStore::new(AuthoredProject::package_store_beside(target));
    for package in archive.product_packages().map_err(EtsProjectError::from)? {
        packages.import_bytes(&package)?;
    }

    let mut import = Import::new(&project, source, &packages)?;
    let mut draft = import.project()?;
    import.set_up_ip(&mut draft)?;

    let text = render_project(&draft)?;
    ProjectStore::write_authored(target, None, &text)?;
    import.store_keys(&mut draft, ProjectStore::open(target)?.initialize()?)?;
    let mut remains = import.remains();
    import.store_programming(target, master_data, &mut remains)?;
    remains.save(target)?;

    // The project is there, whatever is still wrong with it: the operator puts
    // that right in the editor.
    if let Err(error) = AuthoredProject::parse(text)?.validate_download() {
        // The warnings come along, and are about what was so in the file.
        let errors = error.diagnostics().iter().filter(|problem| problem.level == DiagnosticLevel::Error);
        import.report.notes.extend(errors.cloned().map(ImportNote::Problem));
    }

    Ok(import.report)
}

/// A device of the file that is in the project.
struct Placed<'s> {
    source: &'s EtsDevice,
    product: Arc<SelectedProduct>,
    /// What it was read from, to tell a segment coupler.
    leaf: PackageCatalogLeaf,
    /// The one of its line, if it is on one.
    medium: Option<Medium>,
}

struct Import<'s> {
    project: &'s EtsProject,
    source: &'s EtsInstallation,
    packages: &'s PackageStore,
    leaves: Vec<PackageCatalogLeaf>,
    products: BTreeMap<String, Arc<SelectedProduct>>,
    /// The net of each group address, by its identifier in the file.
    nets: BTreeMap<String, (NetId, GroupAddress)>,
    /// The space of each device, by its identifier in the file, and its trades.
    locations: BTreeMap<String, SpaceId>,
    trades: BTreeMap<String, Vec<TradeId>>,
    /// The identifiers that the functions have, which count in the whole
    /// project.
    functions: BTreeSet<String>,
    devices: BTreeMap<ProjectDeviceId, Placed<'s>>,
    /// The addresses that a device in the project has already.
    used: BTreeSet<IndividualAddress>,
    domains: Vec<DomainAddress>,
    /// By the segments that have one.
    connections: BTreeMap<String, EtsConnection>,
    report: ImportReport,
}

impl<'s> Import<'s> {
    fn new(project: &'s EtsProject, source: &'s EtsInstallation, packages: &'s PackageStore) -> Result<Self> {
        let leaves = packages.catalog_index()?.leaves().cloned().collect();
        let mut report = ImportReport { name: project.name.clone(), ..ImportReport::default() };

        let others = project.installations.iter().filter(|other| !std::ptr::eq(*other, source));
        report.notes.extend(others.map(|other| ImportNote::OtherInstallation { name: other.name.clone() }));
        for (what, count) in project.information.not_read.iter().chain(&source.not_read) {
            report.notes.push(ImportNote::NotRead { what: what.clone(), count: *count });
        }

        Ok(Self {
            project,
            source,
            packages,
            leaves,
            products: BTreeMap::new(),
            nets: BTreeMap::new(),
            locations: BTreeMap::new(),
            trades: BTreeMap::new(),
            functions: BTreeSet::new(),
            devices: BTreeMap::new(),
            used: BTreeSet::new(),
            domains: Vec::new(),
            connections: BTreeMap::new(),
            report,
        })
    }

    fn note(&mut self, note: ImportNote) {
        self.report.notes.push(note);
    }

    /// What an export needs besides the project, to make the same one of it.
    fn remains(&self) -> EtsRemains {
        let information = &self.project.information;
        let mut remains = EtsRemains::new(Some(self.project.number));

        if let Some(guid) = &information.guid {
            remains.guid.clone_from(guid);
        }
        remains.information = (!information.rest.is_empty()).then(|| information.rest.to_xml());
        remains.files.clone_from(&self.project.files);
        remains.connections.clone_from(&self.connections);
        remains.devices = self
            .devices
            .iter()
            .map(|(id, Placed { source, .. })| {
                let device = DeviceRemains {
                    id: source.id.clone(),
                    is_tool_key_loaded: source.tool_key.is_some() && source.loaded_tool_key == source.tool_key,
                    are_passwords_loaded: source.are_passwords_loaded,
                    max_apdu: source.programming.max_apdu,
                    max_routing_apdu: source.programming.max_routing_apdu,
                    unbuilt: None,
                    rest: (!source.rest.is_empty()).then(|| source.rest.to_xml()),
                };
                (id.as_str().to_owned(), device)
            })
            .collect();
        remains.nets = self.nets.iter().map(|(id, (net, _))| (net.as_str().to_owned(), id.clone())).collect();
        remains.count();

        remains
    }

    fn project(&mut self) -> Result<ProjectDraft> {
        let information = self.information();
        let nets = self.nets();
        let ranges = self.ranges();
        let mut taken = BTreeSet::new();
        let spaces = self.source.spaces.iter().map(|space| self.space(space, &mut taken)).collect();
        let mut known = BTreeSet::new();
        let trades = self.source.trades.iter().map(|trade| self.trade(trade, &mut known)).collect();

        let mut areas = Vec::new();
        for area in &self.source.areas {
            let mut lines = Vec::new();
            for line in &area.lines {
                lines.push(self.line(area.number, line)?);
            }

            let name = area.labels.name.clone().unwrap_or_else(|| area.number.to_string());
            areas.push(AreaDraft { number: area.number, name, labels: labels(&area.labels), lines });
        }
        let unplaced = self.devices(None, &self.source.unassigned);

        self.report.devices = self.devices.len();
        self.report.nets = nets.len();
        self.report.spaces = taken.len();

        Ok(ProjectDraft { heading: Vec::new(), information, ranges, nets, spaces, trades, areas, unplaced })
    }

    fn information(&mut self) -> ProjectInformation {
        let source = &self.project.information;
        let style = source.group_address_style.as_deref();

        // An installation has a state of its own beside that of the project.
        // Here there is one installation, and so one state.
        let mut labels = labels(&source.labels);
        if labels.completion == Completion::Undefined {
            labels.completion = completion(self.source.completion.as_deref());
        }

        ProjectInformation {
            labels,
            number: source.number.clone(),
            contract: source.contract.clone(),
            start: source.start.clone(),
            end: source.end.clone(),
            group_address_style: style
                .and_then(|style| spelled(GroupAddressStyle::ALL, GroupAddressStyle::as_str, style))
                .unwrap_or(GroupAddressStyle::ThreeLevel),
            tasks: source
                .tasks
                .iter()
                .map(|task| Task { text: task.text.clone(), is_done: task.is_done, about: task.about.clone() })
                .collect(),
        }
    }

    // ================================================================================
    // Group addresses
    // ================================================================================

    fn nets(&mut self) -> Vec<DraftNet> {
        let mut taken = BTreeSet::new();
        let mut nets = Vec::new();

        // ETS has them in the order in which they were made.
        let mut sources: Vec<_> = self.source.group_addresses.iter().collect();
        sources.sort_by_key(|source| source.address);

        for source in sources {
            let address = GroupAddress(source.address.to_be_bytes());
            let id = identifier(source.labels.name.as_deref().unwrap_or_default(), "ga", &mut taken);
            let id = NetId::new(id).expect("the identifier was made for the grammar");

            let dpt = source.data_type.as_deref().and_then(|data_type| {
                let dpt = ProductDptReferences::parse(data_type).map(|types| types.preferred().to_string());
                if dpt.is_none() {
                    let data_type = data_type.to_owned();
                    self.report.notes.push(ImportNote::DataTypeSkipped { address, data_type });
                }

                dpt
            });

            self.nets.insert(source.id.clone(), (id.clone(), address));
            nets.push(DraftNet {
                id,
                labels: labels(&source.labels),
                address,
                dpt,
                central: source.is_central,
                unfiltered: source.is_unfiltered,
                security: match source.is_secured {
                    None => NetSecurityPolicy::Automatic,
                    Some(true) => NetSecurityPolicy::AuthenticationConfidentiality,
                    Some(false) => NetSecurityPolicy::Plain,
                },
            });
        }

        nets
    }

    fn ranges(&mut self) -> Vec<GroupRangeDraft> {
        let mut drafts = Vec::new();
        for range in &self.source.ranges {
            self.range(range, true, &mut drafts);
            for middle in &range.ranges {
                self.range(middle, false, &mut drafts);
                for inner in &middle.ranges {
                    self.skip_range(inner);
                }
            }
        }
        drafts.sort_by_key(|draft| draft.range);

        drafts
    }

    fn range(&mut self, source: &EtsGroupRange, is_main: bool, drafts: &mut Vec<GroupRangeDraft>) {
        let main = source.start >> 11;
        let middle = (source.start >> 8) & 7;
        // The first address of the project is 0/0/1, so a range that starts
        // there has it as its start.
        let (first, size) = if is_main { (main << 11, 0x7ff) } else { ((main << 11) | (middle << 8), 0xff) };
        let is_whole = source.start - first <= u16::from(first == 0) && source.end == first + size;

        let range = GroupRange::new(main as u8, (!is_main).then_some(middle as u8)).filter(|_| is_whole);
        let Some(range) = range else { return self.skip_range(source) };

        // Every address there is in a range, and many of those say nothing.
        // Here only a range that says something is declared.
        if source.labels == EtsLabels::default() && !source.is_unfiltered {
            return;
        }
        drafts.push(GroupRangeDraft {
            range,
            name: source.labels.name.clone(),
            description: source.labels.description.clone(),
            comment: source.labels.comment.clone(),
            unfiltered: source.is_unfiltered,
        });
    }

    fn skip_range(&mut self, source: &EtsGroupRange) {
        self.note(ImportNote::RangeSkipped {
            name: source.labels.name.clone().unwrap_or_default(),
            start: GroupAddress(source.start.to_be_bytes()),
            end: GroupAddress(source.end.to_be_bytes()),
        });
    }

    // ================================================================================
    // Building
    // ================================================================================

    fn space(&mut self, source: &EtsSpace, taken: &mut BTreeSet<String>) -> SpaceTreeDraft {
        let id = identifier(source.labels.name.as_deref().unwrap_or_default(), "space", taken);
        let id = SpaceId::new(id).expect("the identifier was made for the grammar");

        let kind = space_kind(&source.kind).unwrap_or_else(|| {
            self.note(ImportNote::NotRead { what: format!("Space/Type={}", source.kind), count: 1 });
            SpaceKind::Room
        });
        self.locations.extend(source.devices.iter().map(|device| (device.clone(), id.clone())));

        let default_line = source.default_line.as_deref().and_then(|id| {
            let (area, line) = lines(self.source).find(|(_, line)| line.id == id)?;

            Some((area, line.number))
        });
        let details = SpaceDetails { number: source.number.clone(), usage: source.usage.clone(), default_line };

        SpaceTreeDraft {
            space: SpaceDraft { id, kind, labels: labels(&source.labels), details },
            functions: source.functions.iter().map(|function| self.function(function)).collect(),
            spaces: source.spaces.iter().map(|space| self.space(space, taken)).collect(),
        }
    }

    fn function(&mut self, source: &EtsFunction) -> FunctionDraft {
        let id = identifier(source.labels.name.as_deref().unwrap_or_default(), "function", &mut self.functions);

        let mut points = Vec::new();
        for point in &source.points {
            match self.nets.get(&point.link) {
                Some((net, _)) => {
                    points.push(FunctionPoint { net: net.clone(), role: point.role.clone(), name: point.name.clone() })
                }
                None => self.report.notes.push(ImportNote::FunctionPointSkipped { function: id.clone() }),
            }
        }

        FunctionDraft {
            id: FunctionId::new(id).expect("the identifier was made for the grammar"),
            // The first type in the Master Data is the one for all else.
            kind: source.kind.clone().unwrap_or_else(|| "FT-0".to_owned()),
            labels: labels(&source.labels),
            number: source.number.clone(),
            points,
        }
    }

    fn trade(&mut self, source: &EtsTrade, taken: &mut BTreeSet<String>) -> TradeTreeDraft {
        let id = identifier(source.labels.name.as_deref().unwrap_or_default(), "trade", taken);
        let id = TradeId::new(id).expect("the identifier was made for the grammar");

        for device in &source.devices {
            self.trades.entry(device.clone()).or_default().push(id.clone());
        }

        TradeTreeDraft {
            trade: TradeDraft { id, labels: labels(&source.labels), number: source.number.clone() },
            trades: source.trades.iter().map(|trade| self.trade(trade, taken)).collect(),
        }
    }

    // ================================================================================
    // Topology
    // ================================================================================

    fn line(&mut self, area: u8, source: &'s EtsLine) -> Result<LineTreeDraft> {
        let name = source.labels.name.clone().unwrap_or_else(|| format!("{area}.{}", source.number));
        // The reader gives every line a segment, and they are in order.
        let (main, others) = source.segments.split_first().ok_or(Error::UnknownLine(area, source.number))?;

        let at = SegmentRef { area, line: source.number, segment: main.number };
        // The line speaks for its main segment too, which has this name unless
        // somebody gave it another.
        let mut said = main.labels.clone();
        said.name = said.name.filter(|name| name != "Main segment" && Some(name) != source.labels.name.as_ref());
        if said != EtsLabels::default() {
            self.note(ImportNote::NotRead { what: format!("Segment {at}"), count: 1 });
        }
        let medium = self.medium(main, at);
        let domain = self.domain(main, medium, at);
        let line = LineDraft {
            number: source.number,
            name,
            medium,
            domain,
            ip: (medium == Medium::Ip).then(|| self.ip_line()),
        };

        self.connections.extend(main.connection.clone().map(|connection| (at.to_string(), connection)));

        let mut devices = self.devices(Some((at, &line)), &main.devices);
        let mut segments = Vec::new();
        for other in others {
            let at = SegmentRef { segment: other.number, ..at };
            let medium = self.medium(other, at);
            let domain = self.domain(other, medium, at);
            let segment = SegmentDraft {
                number: other.number,
                name: other.labels.name.clone().unwrap_or_else(|| at.to_string()),
                medium,
                domain,
            };

            // Only the segment knows its medium, so its devices are made for it.
            let on_segment = LineDraft { medium, domain, ip: None, ..line.clone() };
            let mut on_segment = self.devices(Some((at, &on_segment)), &other.devices);

            match on_segment.iter().position(|device| self.is_segment_coupler(&device.id)) {
                Some(position) => {
                    let coupler = on_segment.remove(position);
                    self.connections.extend(other.connection.clone().map(|connection| (at.to_string(), connection)));
                    segments.push(SegmentTreeDraft {
                        segment,
                        labels: labels(&other.labels),
                        coupler,
                        devices: on_segment,
                    });
                }
                None => {
                    if !on_segment.is_empty() {
                        self.note(ImportNote::SegmentMerged { segment: at });
                    }
                    if other.connection.is_some() {
                        self.note(ImportNote::NotRead { what: format!("BusAccess of segment {at}"), count: 1 });
                    }
                    for device in &mut on_segment {
                        device.place = Some(SegmentRef::main(area, source.number));
                    }
                    devices.append(&mut on_segment);
                    devices.sort_by_key(|device| (device.address.is_none(), device.address, device.id.clone()));
                }
            }
        }

        Ok(LineTreeDraft { line, labels: labels(&source.labels), devices, segments })
    }

    fn medium(&mut self, segment: &EtsSegment, at: SegmentRef) -> Medium {
        match segment.medium.as_str() {
            "MT-0" => Medium::Tp1,
            "MT-1" => Medium::Pl110,
            "MT-2" => Medium::Rf,
            "MT-5" => Medium::Ip,
            _ => {
                self.note(ImportNote::UnknownMedium { segment: at, medium: segment.medium.clone() });
                Medium::Tp1
            }
        }
    }

    fn domain(&mut self, segment: &EtsSegment, medium: Medium, at: SegmentRef) -> Option<DomainAddress> {
        let written = match medium {
            Medium::Tp1 => return None,
            Medium::Pl110 => segment.domain.and_then(|domain| u8::try_from(domain).ok()).map(DomainAddress::Pl),
            Medium::Rf => segment.domain.filter(|domain| (1..0xffff_ffff_ffff).contains(domain)).map(|domain| {
                let [_, _, domain @ ..] = domain.to_be_bytes();
                DomainAddress::Rf(domain)
            }),
            // An installation without a multicast address of its own is on
            // the standard one, which is also what is proposed below.
            Medium::Ip => segment
                .multicast_address
                .or(self.source.multicast_address)
                .filter(|address| address[0] & 0xf0 == 0xe0)
                .map(DomainAddress::Ip),
        };
        if written.is_none() && medium != Medium::Ip {
            self.note(ImportNote::DomainChosen { segment: at });
        }

        // Without a source of random numbers there is no proposal, and the
        // renderer refuses the line.
        let domain = written.or_else(|| DomainAddress::propose(medium, &self.domains).ok().flatten());
        self.domains.extend(domain);

        domain
    }

    fn ip_line(&self) -> IpLineConfiguration {
        let source = self.source;
        let id = ProjectInstallationId::new(self.project.number & 0x0fff, source.number & 0x0f)
            .expect("both numbers were cut to their widths");

        // A decision that was left to the tool goes by the devices: routing
        // is secured when all of them can.
        let on_ip = || {
            let segments = lines(source).flat_map(|(_, line)| &line.segments);
            segments.filter(|segment| segment.medium == "MT-5").flat_map(|segment| &segment.devices)
        };
        let is_secured = source
            .is_routing_secured
            .unwrap_or_else(|| source.backbone_key.is_some() && on_ip().all(|device| device.tool_key.is_some()));

        IpLineConfiguration {
            project_installation_id: id,
            multicast_latency_tolerance_ms: source.latency_tolerance_ms,
            sync_latency_fraction: source
                .sync_latency_fraction
                .map(|fraction| (fraction.clamp(0.0, 1.0) * 255.0).round() as u8),
            routing: is_secured.then_some(IpServiceSecurity::Secure),
        }
    }

    fn is_segment_coupler(&self, id: &ProjectDeviceId) -> bool {
        let leaf = &self.devices[id].leaf;

        CouplerCapability::parse_list(&leaf.coupler_capabilities).contains(&CouplerCapability::SegmentCoupler)
    }

    // ================================================================================
    // Devices
    // ================================================================================

    /// Those of `sources` that can be read. `on` is the segment they are on,
    /// with the settings that they share there.
    fn devices(&mut self, on: Option<(SegmentRef, &LineDraft)>, sources: &'s [EtsDevice]) -> Vec<ProjectDeviceDraft> {
        // ETS writes them in no order that means anything, and the first one
        // of a name gets it without a number.
        let mut sources: Vec<_> = sources.iter().collect();
        sources.sort_by_key(|source| (source.address.is_none(), source.address));

        let mut drafts = Vec::new();
        for source in sources {
            match self.device(on, source) {
                Ok(draft) => drafts.push(draft),
                Err(error) => self.skip(source, &error),
            }
        }

        // As the project lists them, so that an export and an import of it
        // change nothing.
        drafts.sort_by(|one, other| {
            let key = |draft: &ProjectDeviceDraft| (draft.address.is_none(), draft.address);
            key(one).cmp(&key(other)).then_with(|| one.id.cmp(&other.id))
        });

        drafts
    }

    fn skip(&mut self, source: &EtsDevice, error: &Error) {
        self.note(ImportNote::DeviceSkipped { device: name_of(source), reason: error_message(error) });
    }

    fn device(&mut self, on: Option<(SegmentRef, &LineDraft)>, source: &'s EtsDevice) -> Result<ProjectDeviceDraft> {
        let leaf = self
            .leaves
            .iter()
            .find(|leaf| leaf.product_id == source.product && leaf.hardware2program_id == source.hardware2program)
            .cloned()
            .ok_or_else(|| Error::ProductNotInFile(source.product.clone()))?;
        if !leaf.instantiable {
            return Err(Error::NotInstantiable {
                item: leaf.selector.catalog_item_id,
                registration: leaf.effective_registration.status.to_string(),
            });
        }
        let line = on.map(|(_, line)| line);
        if let Some(line) = line {
            check_medium(&leaf, line.medium)?;
        }
        let product = self.product(&leaf)?;

        let name = source.labels.name.as_deref().unwrap_or(&leaf.name);
        let id = identifier_for(name, "device", |id| self.devices.contains_key(id));
        let id = ProjectDeviceId::new(id).expect("the identifier was made for the grammar");

        let place = on.map(|(at, _)| at);
        let address = place.zip(source.address).map(|(at, number)| IndividualAddress::new(at.area, at.line, number));
        let is_free = address.is_none_or(|address| self.used.insert(address));
        if let Some(address) = address.filter(|_| !is_free) {
            self.note(ImportNote::AddressTaken { device: id.clone(), address });
        }
        let address = address.filter(|_| is_free);
        let couples_line = address.is_some_and(|address| address.device() == 0) && place.is_some_and(|at| at.is_main());
        let settings = product::settings(&product, &id, source, &mut self.report.notes);
        let mut objects = BTreeMap::new();
        for (number, settings) in settings.objects.shown {
            let object = self.object(&id, &number.to_string(), settings);
            self.report.links += object.memberships.len();
            objects.insert(number, object.shown_as(number));
        }
        let mut inactive_objects = BTreeMap::new();
        for (object, settings) in settings.objects.hidden {
            let settings = self.object(&id, &object, settings);
            inactive_objects.insert(object, settings);
        }
        for (object, links) in settings.objects.unknown {
            let links = links.iter().filter_map(|link| Some(self.nets.get(link)?.1)).collect();
            self.note(ImportNote::ObjectSkipped { device: id.clone(), object, links });
        }

        let is_secured = source.tool_key.is_some() && leaf.supports_data_secure == Some(true);
        let package = ProjectPackageId::from_bytes(*leaf.selector.package.as_bytes());
        let catalog_item = leaf.selector.catalog_item_id.clone();
        let medium = line.map(|line| line.medium);
        self.devices.insert(id.clone(), Placed { source, product, leaf, medium });

        Ok(ProjectDeviceDraft {
            id,
            labels: labels(&source.labels),
            location: self.locations.get(&source.id).cloned(),
            active: true,
            product: ProductReference::Package { package, catalog_item },
            place,
            address,
            medium,
            domain: line.and_then(|line| line.domain),
            ip_line: line.and_then(|line| line.ip),
            ip: None,
            routing: couples_line.then_some(CouplerRoutingPolicy::Filter),
            serial: source.serial,
            max_apdu: None,
            data_secure: if is_secured { DataSecureMode::Enabled } else { DataSecureMode::Disabled },
            rf: ProjectDeviceRf { retransmitter: source.is_rf_retransmitter, ..ProjectDeviceRf::default() },
            parameters: settings.parameters,
            inactive_parameters: settings.inactive_parameters,
            objects,
            inactive_objects,
            details: DeviceDetails {
                installation_hints: source.installation_hints.clone(),
                is_broken: source.is_broken,
                trades: self.trades.get(&source.id).cloned().unwrap_or_default(),
                interfaces: self.interfaces(source),
                // Those of the addresses it takes, which is not known yet.
                address_labels: BTreeMap::new(),
            },
            nets: BTreeMap::new(),
        })
    }

    /// What the file says of the connections for computers. Those with nothing
    /// but a password have it in the key store only.
    fn interfaces(&mut self, source: &EtsDevice) -> BTreeMap<u8, BusInterface> {
        let read = |interface: &EtsInterface| {
            let mut nets: Vec<NetId> = Vec::new();
            for (net, _) in interface.links.iter().filter_map(|link| self.nets.get(link)) {
                if !nets.contains(net) {
                    nets.push(net.clone());
                }
            }

            (interface.number, BusInterface { labels: labels(&interface.labels), nets })
        };

        let mut interfaces: BTreeMap<_, _> = source.interfaces.iter().map(read).collect();
        interfaces.retain(|_, interface| *interface != BusInterface::default());

        interfaces
    }

    /// Devices of one product share it: parsing it takes longer than all else.
    fn product(&mut self, leaf: &PackageCatalogLeaf) -> Result<Arc<SelectedProduct>> {
        let item = &leaf.selector.catalog_item_id;
        if let Some(product) = self.products.get(item) {
            return Ok(Arc::clone(product));
        }

        let product = Arc::new(self.packages.open(leaf.selector.package)?.load_product(&leaf.selector)?);
        self.products.insert(item.clone(), Arc::clone(&product));

        Ok(product)
    }

    /// What the project says of the object `name` of the device `id`.
    fn object(&mut self, id: &ProjectDeviceId, name: &str, settings: product::ObjectSettings) -> InactiveObject {
        let mut nets: Vec<&NetId> = Vec::new();
        for link in &settings.links {
            match self.nets.get(link) {
                Some((net, _)) if !nets.contains(&net) => nets.push(net),
                Some(_) => {}
                None => {
                    let note = ImportNote::UnknownGroupAddress { device: id.clone(), object: name.to_owned() };
                    self.report.notes.push(note);
                }
            }
        }

        let memberships = nets.into_iter().enumerate().map(|(index, net)| ObjectMembership {
            net: net.clone(),
            role: if index == 0 { MembershipRole::Primary } else { MembershipRole::Additional },
            span: NO_SPAN,
        });

        InactiveObject {
            texts: settings.texts,
            memberships: memberships.collect(),
            flags: settings.flags,
            span: NO_SPAN,
        }
    }

    // ================================================================================
    // KNX/IP
    // ================================================================================

    /// Set up the KNX/IP side of the devices that have one.
    ///
    /// Which line that side is on takes the whole topology: a router is on the
    /// line above. So this goes by the project without it.
    fn set_up_ip(&mut self, draft: &mut ProjectDraft) -> Result<()> {
        let project = AuthoredProject::parse(render_project(draft)?)?;

        for device in devices_mut(draft) {
            let Placed { source, product, medium, .. } = &self.devices[&device.id];
            let notes = &mut self.report.notes;
            let note = |reason| ImportNote::IpSettingsSkipped { device: device.id.clone(), reason };

            let is_secured = source.authentication_code.is_some() || source.management_password.is_some();
            let has_secured_tunnels = source.interfaces.iter().any(|interface| interface.password.is_some());
            // These are addresses of a line, and mean nothing without one.
            let place = device.place;
            let at = |number| place.map(|place| IndividualAddress::new(place.area, place.line, number));
            let mut additional: Vec<_> = additional_addresses(source).filter_map(at).collect();
            if place.is_none() && !source.additional_addresses.is_empty() {
                let what = format!("AdditionalAddresses ({})", device.id);
                notes.push(ImportNote::NotRead { what, count: source.additional_addresses.len() });
            }

            let side = ip_side(product.product(), *medium);
            let accepted = side.map_or(0, |side| side.additional_addresses).min(additional.len());
            let addresses = additional.split_off(accepted);
            if !addresses.is_empty() {
                notes.push(ImportNote::AdditionalAddressesSkipped { device: device.id.clone(), addresses });
            }

            let labelled = source
                .additional_addresses
                .iter()
                .filter_map(|address| Some((at(address.number)?, labels(&address.labels))));
            device.details.address_labels =
                labelled.filter(|(at, labels)| additional.contains(at) && *labels != Labels::default()).collect();

            let ip = source.ip.as_ref().filter(|ip| ip.is_fixed);
            let Some(side) = side else {
                if ip.is_some() {
                    notes.push(note(IpProblem::NoIpSide));
                }
                continue;
            };

            let name = source.labels.name.as_deref().unwrap_or(device.id.as_str());
            let first = first_configuration(&project, &project.devices[&device.id], &side, name);
            let mut next = first.clone();
            next.additional_individual_addresses = additional;
            next.multicast_ttl = self.source.multicast_ttl.unwrap_or(next.multicast_ttl);

            match ip.map(|ip| (ip.address, ip.subnet_mask)) {
                Some((Some(address), Some(subnet_mask))) => {
                    // A device that only talks to its own network has none.
                    let default_gateway = ip.and_then(|ip| ip.default_gateway).unwrap_or_default();
                    next.assignment = IpAssignment::Fixed { address, subnet_mask, default_gateway };
                }
                Some(_) => notes.push(note(IpProblem::IncompleteAddress)),
                None => {}
            }

            let routes_securely =
                next.security.as_ref().is_some_and(|security| security.routing == IpServiceSecurity::Secure);
            if let (Some(security), Some(_)) = (&mut next.security, &source.tool_key) {
                if is_secured {
                    security.device_management = IpServiceSecurity::Secure;
                }
                if has_secured_tunnels {
                    security.tunnelling = IpServiceSecurity::Secure;
                }
            } else if routes_securely {
                // Without a tool key the device is not commissioned securely,
                // and cannot follow its line. Settings would have to say that
                // it does.
                next.security = None;
            }
            assign_users(&first, &mut next, &side);

            device.ip = Some(next);
        }

        Ok(())
    }
}

// ================================================================================
// Spellings
// ================================================================================

/// Every line of the installation, with the number of its area.
fn lines(source: &EtsInstallation) -> impl Iterator<Item = (u8, &EtsLine)> {
    source.areas.iter().flat_map(|area| area.lines.iter().map(|line| (area.number, line)))
}

fn devices_mut(draft: &mut ProjectDraft) -> impl Iterator<Item = &mut ProjectDeviceDraft> {
    let on_lines = draft.areas.iter_mut().flat_map(|area| &mut area.lines).flat_map(|line| {
        let on_segments = line
            .segments
            .iter_mut()
            .flat_map(|segment| std::iter::once(&mut segment.coupler).chain(&mut segment.devices));

        line.devices.iter_mut().chain(on_segments)
    });

    on_lines.chain(&mut draft.unplaced)
}

/// An identifier that is not `taken` yet, and is from now on.
fn identifier(name: &str, kind: &str, taken: &mut BTreeSet<String>) -> String {
    let id = identifier_for(name, kind, |id| taken.contains(id));
    taken.insert(id.clone());

    id
}

fn labels(source: &EtsLabels) -> Labels {
    Labels {
        name: source.name.clone(),
        description: source.description.clone(),
        comment: source.comment.clone(),
        completion: completion(source.completion.as_deref()),
    }
}

fn completion(source: Option<&str>) -> Completion {
    source.and_then(|name| spelled(Completion::ALL, Completion::as_str, name)).unwrap_or(Completion::Undefined)
}

fn additional_addresses(source: &EtsDevice) -> impl Iterator<Item = u8> {
    source.additional_addresses.iter().map(|address| address.number)
}

/// What to call a device that is not in the project.
fn name_of(device: &EtsDevice) -> String {
    device.labels.name.clone().unwrap_or_else(|| device.id.clone())
}

fn space_kind(name: &str) -> Option<SpaceKind> {
    spelled(SpaceKind::ALL, SpaceKind::as_str, name)
}

/// The one of `all` that the file calls `name`. The values have the same names
/// here, but for their spelling: `BuildingPart` is `building_part`.
fn spelled<T: Copy>(all: &[T], spelling: impl Fn(T) -> &'static str, name: &str) -> Option<T> {
    all.iter().copied().find(|value| spelling(*value).replace('_', "").eq_ignore_ascii_case(name))
}
