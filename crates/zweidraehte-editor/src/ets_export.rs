//! A `.knxproj` from a project: the way back of [`ets_import`](crate::ets_import).
//!
//! ```mermaid
//! flowchart LR
//!     source[project.knx] --> installation
//!     store[package store] --> references[references of each product] --> installation
//!     keys[keys.toml] --> installation[installation] --> file[.knxproj]
//!     remains[ets/] --> file
//!     store --> file
//! ```
//!
//! ETS and a project name parameters and objects in different ways, so each
//! device is made from its product first. The file has what ETS cannot work
//! out itself: which objects a device has now and which channels they are in,
//! it calculates when it opens the project.
//!
//! What a project has and ETS does not is in the [`ExportReport`].

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU8;
use std::path::Path;
use std::sync::Arc;

use zweidraehte_commissioning::product_configuration;
use zweidraehte_ets_files::Device;
use zweidraehte_ets_files::archive::{
    EtsProject, PackageCatalogIndex, PackageCatalogLeaf, PackageCatalogSelector, PackageDigest, PackageStore,
    ProjectExportError, StoredPackage, UsedProducts, write_project,
};
use zweidraehte_ets_files::installation::{
    EtsAdditionalAddress, EtsArea, EtsCertificate, EtsConnection, EtsDevice, EtsFunction, EtsFunctionPoint,
    EtsGroupAddress, EtsGroupRange, EtsInformation, EtsInstallation, EtsInterface, EtsIpConfig, EtsLabels, EtsLine,
    EtsRest, EtsSegment, EtsSpace, EtsTask, EtsTrade, InstallationError, Secret, module_places,
};
use zweidraehte_ets_files::runtime::{ProductConfiguration, apply_configuration};
use zweidraehte_ets_files::signing::{ConverterKey, unsignable_character};
use zweidraehte_project::{
    AuthoredProject, BuildingSpace, Completion, CouplerRoutingPolicy, DomainAddress, FunctionId, GroupRange,
    InactiveObject, IpAssignment, IpLineConfiguration, IpServiceSecurity, KeyId, KeyKind, KeyMaterialSource, KeyOrigin,
    KeyScope, KeyStoreError, Labels, LoadedKeyRecord, Medium, NetId, NetSecurityPolicy, ProductReference,
    ProjectDevice, ProjectDeviceId, ProjectStore, SecretBytes, SegmentRef, SenderIdentity, TopologyLine, TradeTree,
    format_serial, parse_access_key, parse_fdsk, parse_key16,
};
use zweidraehte_proto::address::GroupAddress;

use crate::ets_rest::{DeviceRemains, EtsRemains};
use crate::ip::{MANAGEMENT, ip_side, tunnel_user};
use crate::keyring::write_private;
use crate::{Error, Result, error_message};

mod product;
mod programming;
mod report;
#[cfg(test)]
pub(crate) mod tests;

pub use report::{ExportNote, ExportReport, ProjectSetting};

/// Write the project at `project`, as it is saved, to the `.knxproj` at `file`.
/// A file that is there is replaced: whoever chose it was asked.
///
/// With a `password`, ETS asks for it before it opens the project. The file has
/// every key and password of the installation in it, so without one it has to
/// be kept as well as the keys of the project themselves. `key` is the one that
/// ETS expects the signatures of the file from.
///
/// What has no identifier in ETS yet gets one, which is stored beside the
/// project: the next export then has the same project with the same devices.
///
/// `master_data` is the document that the project is programmed with, where one
/// was chosen. ETS shows what is up to date in each device, which is compared
/// with it.
///
/// This reads every product, which takes seconds for a large project.
pub fn export_ets_project(
    project: &Path,
    file: &Path,
    password: Option<&str>,
    key: &ConverterKey,
    master_data: Option<&Path>,
) -> Result<ExportReport> {
    let store = ProjectStore::open(project)?;
    let packages = PackageStore::new(AuthoredProject::package_store_beside(project));
    let index = packages.catalog_index()?;

    let known = EtsRemains::load(project)?;
    let remains = known.clone().unwrap_or_else(|| {
        let mut lines = store.authored().topology_lines().filter_map(|line| line.ip);
        EtsRemains::new(lines.next().map(|line| line.project_installation_id.project()))
    });

    let mut export = Export::new(&store, &packages, &index, remains)?;
    match programming::statuses(project, master_data) {
        Ok((statuses, unbuildable)) => export.take_statuses(statuses, unbuildable),
        Err(error) => export.report.notes.push(ExportNote::ProgrammingUnknown { reason: error_message(&error) }),
    }
    let installation = export.installation()?;
    let information = export.information()?;
    let Export { leaves, devices, mut remains, mut report, .. } = export;
    remains.devices = devices;

    let mut result = EtsProject::default();
    result.name = information.labels.name.clone().unwrap_or_else(|| {
        // A project of ours needs no name, but a list of projects shows it.
        project.file_stem().unwrap_or_default().to_string_lossy().into_owned()
    });
    result.number = remains.number;
    result.information = information;
    result.information.labels.name.get_or_insert_with(|| result.name.clone());
    result.installations = vec![installation];
    for (path, bytes) in &remains.files {
        match unsignable_character(path) {
            Some(character) => report.notes.push(ExportNote::FileSkipped { path: path.clone(), character }),
            None => {
                result.files.insert(path.clone(), bytes.clone());
            }
        }
    }

    let mut archives = Vec::new();
    for (package, leaves) in &leaves {
        let archive = packages.open(*package)?.open_archive().map_err(ProjectExportError::from)?;
        archives.push((archive, leaves));
    }
    let products: Vec<_> = archives
        .iter()
        .map(|(archive, leaves)| UsedProducts { package: archive.raw_archive(), leaves: leaves.as_slice() })
        .collect();
    let bytes = write_project(&result, &products, password, key)?;

    if known.as_ref() != Some(&remains) {
        remains.save_document(project)?;
    }
    write_private(file, &bytes).map_err(|source| Error::Write { path: file.to_owned(), source })?;

    Ok(report)
}

struct Export<'p> {
    project: &'p AuthoredProject,
    store: &'p ProjectStore,
    packages: &'p PackageStore,
    index: &'p PackageCatalogIndex,
    remains: EtsRemains,
    /// The products in use, by their package.
    leaves: BTreeMap<PackageDigest, Vec<&'p PackageCatalogLeaf>>,
    /// Where the modules of each program are written, by its identifier.
    places: BTreeMap<String, BTreeMap<String, Vec<u32>>>,
    /// The identifiers in the file.
    nets: BTreeMap<&'p NetId, String>,
    lines: BTreeMap<(u8, u8), String>,
    devices: BTreeMap<String, DeviceRemains>,
    /// The users of each device whose password the project has.
    password_users: BTreeMap<String, Vec<NonZeroU8>>,
    /// Which parts each device holds as the project has them now.
    statuses: programming::Statuses,
    report: ExportReport,
}

impl<'p> Export<'p> {
    fn new(
        store: &'p ProjectStore,
        packages: &'p PackageStore,
        index: &'p PackageCatalogIndex,
        remains: EtsRemains,
    ) -> Result<Self> {
        let mut password_users: BTreeMap<String, Vec<NonZeroU8>> = BTreeMap::new();
        let keys = store.keys().map(|keys| keys.list()).transpose()?;
        for key in keys.unwrap_or_default() {
            if let KeyScope::IpUser { interface, user_id } = key.id.scope {
                password_users.entry(interface).or_default().push(user_id);
            }
        }

        let project = store.authored();

        // The file has the addresses in their order.
        let mut nets: Vec<_> = project.nets.values().collect();
        nets.sort_by_key(|net| net.address.0);
        let nets = (1..).zip(nets).map(|(number, net)| (&net.id, format!("GA-{number}"))).collect();

        let lines = project.topology_tree().into_iter().flat_map(|area| area.lines);
        let lines = (1..).zip(lines).map(|(number, line)| ((line.area, line.number), format!("L-{number}"))).collect();

        // A device that was in ETS keeps the identifier it had there.
        let numbers = remains.devices.values().filter_map(|device| device.id.strip_prefix("DI-")?.parse::<u32>().ok());
        let mut next = numbers.max().unwrap_or(0);
        let devices = project.devices.keys().map(|id| {
            let device = remains.devices.get(id.as_str()).cloned().unwrap_or_else(|| {
                next += 1;
                DeviceRemains { id: format!("DI-{next}"), ..DeviceRemains::default() }
            });
            (id.as_str().to_owned(), device)
        });
        let devices = devices.collect();

        Ok(Self {
            project,
            store,
            packages,
            index,
            remains,
            leaves: BTreeMap::new(),
            places: BTreeMap::new(),
            nets,
            lines,
            devices,
            password_users,
            statuses: programming::Statuses::new(),
            report: ExportReport::default(),
        })
    }

    fn note_setting(&mut self, owner: impl ToString, setting: ProjectSetting) {
        self.report.notes.push(ExportNote::NoSuchSetting { owner: owner.to_string(), setting });
    }

    fn information(&self) -> Result<EtsInformation> {
        let source = &self.project.information;
        let mut information = EtsInformation::default();

        information.labels = labels(&source.labels);
        information.number.clone_from(&source.number);
        information.contract.clone_from(&source.contract);
        information.start = source.start.as_deref().map(date_time);
        information.end = source.end.as_deref().map(date_time);
        information.group_address_style = Some(spelled(source.group_address_style.as_str()));
        information.guid = Some(self.remains.guid.clone());
        information.tasks = source
            .tasks
            .iter()
            .map(|source| {
                let mut task = EtsTask::default();
                task.text.clone_from(&source.text);
                task.is_done = source.is_done;
                task.about.clone_from(&source.about);
                task
            })
            .collect();
        if let Some(rest) = &self.remains.information {
            information.rest = EtsRest::parse(rest)?;
        }

        if let Some(keys) = self.store.keys() {
            for certificate in keys.certificates()? {
                let fdsk = parse_fdsk(secret_text(&certificate.spelled.text))?;
                // A key that was typed in does not say whose it is, but the
                // device it was typed in for can.
                let of_device = match &certificate.scope {
                    KeyScope::Device(id) => self
                        .project
                        .devices
                        .values()
                        .find(|device| device.id.as_str() == id)
                        .and_then(|device| device.serial),
                    KeyScope::SerialNumber(serial) => Some(*serial),
                    _ => None,
                };
                if let Some(serial) = certificate.serial.or(of_device) {
                    information.certificates.push(EtsCertificate::new(serial, Secret::key(fdsk.key())));
                }
            }
        }

        Ok(information)
    }

    fn installation(&mut self) -> Result<EtsInstallation> {
        let project = self.project;
        let mut installation = EtsInstallation::default();

        // Settings that a project has for each KNX/IP line, and ETS for all of
        // them. The lines of one installation agree on them.
        let ip = project.topology_lines().find_map(|line| Some((line.domain, line.ip?)));
        if let Some((domain, line)) = ip {
            installation.number = line.project_installation_id.installation();
            installation.multicast_address = match domain {
                Some(DomainAddress::Ip(address)) => Some(address),
                _ => None,
            };
            installation.is_routing_secured = line.routing.map(|routing| routing == IpServiceSecurity::Secure);
            installation.latency_tolerance_ms = line.multicast_latency_tolerance_ms;
            installation.sync_latency_fraction = line
                .sync_latency_fraction
                .filter(|fraction| *fraction != IpLineConfiguration::DEFAULT_SYNC_LATENCY_FRACTION)
                // ETS has the share in percent with one digit behind the point.
                .map(|fraction| (f64::from(fraction) / 255.0 * 1000.0).round() / 1000.0);
        }
        const USUAL_TTL: u8 = 16;
        let mut ttl = project.devices.values().filter_map(|device| Some(device.ip.as_ref()?.multicast_ttl));
        installation.multicast_ttl = ttl.find(|ttl| *ttl != USUAL_TTL);

        let ids = [KeyId { scope: KeyScope::Project, kind: KeyKind::AccessKey }, KeyId {
            scope: KeyScope::IpBackbone,
            kind: KeyKind::BackboneKey,
        }];
        if let Some([access, backbone]) = self.keys(&ids)?.as_deref() {
            installation.bcu_key = access.as_deref().map(parse_access_key).transpose()?;
            installation.backbone_key = backbone.as_deref().map(digits).transpose()?;
        }

        installation.group_addresses = self.group_addresses()?;
        installation.ranges = self.ranges();
        for area in project.topology_tree() {
            let mut result = EtsArea::default();
            result.number = area.number;
            result.labels = EtsLabels { name: Some(area.name.clone()), ..labels(&area.labels) };
            for line in &area.lines {
                result.lines.push(self.line(line, installation.multicast_address)?);
            }
            installation.areas.push(result);
        }
        installation.unassigned = self.devices(&project.devices_without_line())?;
        installation.spaces = project.building_tree().iter().map(|space| self.space(space)).collect();
        installation.trades = project.trade_tree().iter().map(|trade| self.trade(trade)).collect();

        for sender in project.external_senders.keys() {
            self.note_setting(sender, ProjectSetting::ExternalSender);
        }

        self.report.devices = project.devices.len();
        self.report.nets = project.nets.len();
        self.report.spaces = project.spaces.len();

        Ok(installation)
    }

    /// The credentials as they are spelled, in the order of `ids`. `None`
    /// without a key store.
    fn keys(&self, ids: &[KeyId]) -> Result<Option<Vec<Option<String>>>> {
        let Some(keys) = self.store.keys() else { return Ok(None) };
        let spelled = keys.spelled(ids)?;

        Ok(Some(spelled.into_iter().map(|key| Some(secret_text(&key?.text).to_owned())).collect()))
    }

    // ================================================================================
    // Group addresses
    // ================================================================================

    fn group_addresses(&self) -> Result<Vec<EtsGroupAddress>> {
        let mut nets: Vec<_> = self.project.nets.values().collect();
        nets.sort_by_key(|net| net.address.0);

        let ids: Vec<_> = nets
            .iter()
            .map(|net| KeyId { scope: KeyScope::Group(net.id.as_str().to_owned()), kind: KeyKind::GroupKey })
            .collect();
        let keys = self.keys(&ids)?.unwrap_or_else(|| vec![None; nets.len()]);

        nets.into_iter()
            .zip(keys)
            .map(|(net, key)| {
                let mut address = EtsGroupAddress::default();
                address.id = self.nets[&net.id].clone();
                address.address = u16::from_be_bytes(net.address.0);
                address.labels = labels(&net.labels);
                if address.labels.name.is_none() && !is_numbered(net.id.as_str(), "ga") {
                    address.labels.name = Some(net.id.as_str().to_owned());
                }
                address.data_type = net.dpt.as_deref().and_then(product::data_type);
                address.is_central = net.central;
                address.is_unfiltered = net.unfiltered;
                address.is_secured = match net.security {
                    NetSecurityPolicy::Automatic => None,
                    NetSecurityPolicy::Plain => Some(false),
                    NetSecurityPolicy::Authentication | NetSecurityPolicy::AuthenticationConfidentiality => Some(true),
                };
                address.key = key.as_deref().map(digits).transpose()?;

                Ok(address)
            })
            .collect()
    }

    /// The main groups with the middle groups in them. In ETS an address is
    /// always in a range, so there is one for each address, whether the project
    /// says something of it or not.
    fn ranges(&self) -> Vec<EtsGroupRange> {
        let declared = &self.project.group_ranges;
        let used = self.project.nets.values().flat_map(|net| ranges_of(net.address));
        let all: BTreeSet<GroupRange> = declared.keys().copied().chain(used).collect();

        let range = |range: GroupRange| {
            let first = (u16::from(range.main()) << 11) | (u16::from(range.middle().unwrap_or(0)) << 8);
            let size = if range.middle().is_some() { 0xff } else { 0x7ff };

            let mut result = EtsGroupRange::default();
            // 0/0/0 is the broadcast, and no group address.
            result.start = first.max(1);
            result.end = first | size;
            if let Some(source) = declared.get(&range) {
                result.labels.name.clone_from(&source.name);
                result.labels.description.clone_from(&source.description);
                result.labels.comment.clone_from(&source.comment);
                result.is_unfiltered = source.unfiltered;
            }
            result
        };

        // A main group orders before its middle groups.
        let mut ranges: Vec<EtsGroupRange> = Vec::new();
        for next in all {
            match next.middle() {
                None => ranges.push(range(next)),
                Some(_) => {
                    let main = GroupRange::new(next.main(), None).expect("a middle group is in a valid main group");
                    if ranges.last().is_none_or(|last| last.end >> 11 != u16::from(next.main())) {
                        ranges.push(range(main));
                    }
                    ranges.last_mut().expect("one was put there").ranges.push(range(next));
                }
            }
        }

        ranges
    }

    // ================================================================================
    // Building and trades
    // ================================================================================

    fn space(&self, source: &BuildingSpace) -> EtsSpace {
        let details = &self.project.spaces[&source.id].details;
        let mut space = EtsSpace::default();

        space.kind = spelled(source.kind.as_str());
        space.labels = labels(&source.labels);
        space.number.clone_from(&details.number);
        space.usage.clone_from(&details.usage);
        space.default_line = details.default_line.and_then(|line| self.lines.get(&line).cloned());
        space.devices = self.device_ids(&source.devices);
        space.functions = source.functions.iter().map(|function| self.function(function)).collect();
        space.spaces = source.spaces.iter().map(|space| self.space(space)).collect();

        space
    }

    fn function(&self, id: &FunctionId) -> EtsFunction {
        let source = &self.project.functions[id];
        let mut function = EtsFunction::default();

        function.kind = Some(source.kind.clone());
        function.labels = labels(&source.labels);
        function.number.clone_from(&source.number);
        for source in &source.points {
            let mut point = EtsFunctionPoint::default();
            point.link = self.nets[&source.net].clone();
            point.role.clone_from(&source.role);
            point.name.clone_from(&source.name);
            function.points.push(point);
        }

        function
    }

    fn trade(&self, source: &TradeTree) -> EtsTrade {
        let authored = &self.project.trades[&source.id];
        let mut trade = EtsTrade::default();

        trade.labels = labels(&authored.labels);
        trade.number.clone_from(&authored.number);
        trade.devices = self.device_ids(&source.devices);
        trade.trades = source.trades.iter().map(|trade| self.trade(trade)).collect();

        trade
    }

    fn device_ids(&self, devices: &[ProjectDeviceId]) -> Vec<String> {
        devices.iter().map(|device| self.devices[device.as_str()].id.clone()).collect()
    }

    // ================================================================================
    // Topology
    // ================================================================================

    fn line(&mut self, source: &TopologyLine, multicast: Option<[u8; 4]>) -> Result<EtsLine> {
        let mut line = EtsLine::default();
        line.id = self.lines[&(source.area, source.number)].clone();
        line.number = source.number;
        line.labels = EtsLabels { name: Some(source.name.clone()), ..labels(&source.labels) };
        let mut main = self.segment(source.medium, source.domain, multicast, &source.devices)?;
        main.connection = self.connection(SegmentRef::main(source.area, source.number));
        line.segments.push(main);

        for source in &source.segments {
            let devices: Vec<_> = std::iter::once(&source.coupler).chain(&source.devices).cloned().collect();
            let mut segment = self.segment(source.medium, source.domain, multicast, &devices)?;
            segment.number = source.at.segment;
            segment.connection = self.connection(source.at);
            segment.labels = EtsLabels { name: Some(source.name.clone()), ..labels(&source.labels) };
            line.segments.push(segment);
        }

        Ok(line)
    }

    /// The interface that ETS reached the segment through.
    fn connection(&self, at: SegmentRef) -> Option<EtsConnection> {
        self.remains.connections.get(&at.to_string()).cloned()
    }

    /// A segment without a name of its own and without its connection. `multicast` is the address of the
    /// installation.
    fn segment(
        &mut self,
        medium: Medium,
        domain: Option<DomainAddress>,
        multicast: Option<[u8; 4]>,
        devices: &[ProjectDeviceId],
    ) -> Result<EtsSegment> {
        let mut segment = EtsSegment::default();

        segment.medium = match medium {
            Medium::Tp1 => "MT-0",
            Medium::Pl110 => "MT-1",
            Medium::Rf => "MT-2",
            Medium::Ip => "MT-5",
        }
        .to_owned();
        match domain {
            Some(DomainAddress::Pl(domain)) => segment.domain = Some(domain.into()),
            Some(DomainAddress::Rf([a, b, c, d, e, f])) => {
                segment.domain = Some(u64::from_be_bytes([0, 0, a, b, c, d, e, f]));
            }
            Some(DomainAddress::Ip(address)) => {
                segment.multicast_address = Some(address).filter(|address| Some(*address) != multicast);
            }
            None => {}
        }
        segment.devices = self.devices(devices)?;

        Ok(segment)
    }

    fn devices(&mut self, devices: &[ProjectDeviceId]) -> Result<Vec<EtsDevice>> {
        let mut read = |id: &ProjectDeviceId| {
            let device = self.device(&self.project.devices[id]);
            device.map_err(|error| Error::Device { device: id.clone(), error: Box::new(error) })
        };

        devices.iter().map(&mut read).collect()
    }

    fn device(&mut self, source: &'p ProjectDevice) -> Result<EtsDevice> {
        let ProductReference::Package { package, catalog_item } = &source.product;
        let digest = PackageDigest::from_bytes(*package.as_bytes());
        let selector = PackageCatalogSelector { package: digest, catalog_item_id: catalog_item.clone() };
        let stored = self.packages.open(digest)?;
        let selected = Arc::new(stored.load_product(&selector)?);
        let leaf = self.index.leaf(&selector).ok_or_else(|| Error::ProductNotInFile(catalog_item.clone()))?;
        let used = self.leaves.entry(digest).or_default();
        if !used.iter().any(|known| known.selector == leaf.selector) {
            used.push(leaf);
        }

        let mut result = EtsDevice::default();
        let remains = self.devices[source.id.as_str()].clone();
        let was_in_ets = self.remains.devices.contains_key(source.id.as_str());
        result.id.clone_from(&remains.id);
        if let Some(rest) = &remains.rest {
            result.rest = EtsRest::parse(rest)?;
        }
        result.labels = labels(&source.labels);
        if !was_in_ets {
            result.labels.name.get_or_insert_with(|| source.id.as_str().to_owned());
        }
        result.address = source.address.map(|address| address.device());
        result.product.clone_from(&leaf.product_id);
        result.hardware2program.clone_from(&leaf.hardware2program_id);
        result.serial = source.serial;
        result.is_rf_retransmitter = source.rf.retransmitter;
        result.installation_hints.clone_from(&source.details.installation_hints);
        result.is_broken = source.details.is_broken;
        result.programming = self.programming(source, &remains);

        let side = ip_side(selected.product(), source.medium);
        let mut device = Device::from_product(selected, None, None);
        // A product refuses settings for an object that is hidden. Here they
        // only cost the object, and not the whole export.
        let configuration = ProductConfiguration { objects: Vec::new(), ..product_configuration(source) };
        apply_configuration(&mut device, &configuration)?;
        self.settings(source, &device, &stored, &mut result)?;
        if let Some(program) = leaf.application_program_id() {
            // Without additional addresses the first tunnel is on the address
            // of the device itself.
            let is_on_own = side.is_none_or(|side| side.additional_addresses == 0);
            self.interfaces(source, program, is_on_own, &mut result)?;
        }
        self.credentials(source, &remains, &mut result)?;

        if let Some(ip) = &source.ip {
            let mut config = EtsIpConfig::default();
            if let IpAssignment::Fixed { address, subnet_mask, default_gateway } = ip.assignment {
                config.is_fixed = true;
                config.address = Some(address);
                config.subnet_mask = Some(subnet_mask);
                config.default_gateway = Some(default_gateway);
            }
            result.ip = Some(config);

            for address in &ip.additional_individual_addresses {
                let mut additional = EtsAdditionalAddress::default();
                additional.number = address.device();
                additional.labels = source.details.address_labels.get(address).map(labels).unwrap_or_default();
                result.additional_addresses.push(additional);
            }
        }

        let has_rf_multi = source.rf.slow_resender || !source.rf.ack_slots.is_empty();
        let routes_otherwise = source.routing.is_some_and(|routing| routing != CouplerRoutingPolicy::Filter);
        for (is_set, setting) in [
            (!source.active, ProjectSetting::Inactive),
            (routes_otherwise, ProjectSetting::Routing),
            (source.max_apdu.is_some(), ProjectSetting::MaxApdu),
            (has_rf_multi, ProjectSetting::RfMulti),
        ] {
            if is_set {
                self.note_setting(&source.id, setting);
            }
        }

        Ok(result)
    }

    /// The parameters, objects and module instances of `device`, which is
    /// `source` with its product.
    fn settings(
        &mut self,
        source: &ProjectDevice,
        device: &Device,
        package: &StoredPackage,
        result: &mut EtsDevice,
    ) -> Result<()> {
        let program = &device.program().id;
        if !self.places.contains_key(program) {
            let xml = package.application_program_xml(program)?;
            let places = module_places(&xml).map_err(InstallationError::from)?;
            self.places.insert(program.clone(), places);
        }
        let modules = product::Modules::new(device, &self.places[program]);

        for parameter in source.parameters.iter().chain(&source.inactive_parameters) {
            match product::parameter(device, &modules, parameter) {
                Some(parameter) => result.parameters.push(parameter),
                None => self
                    .report
                    .notes
                    .push(ExportNote::ValueInactive { device: source.id.clone(), parameter: parameter.id.clone() }),
            }
        }

        // What the project says of a parameter goes first.
        let written: BTreeSet<_> = result.parameters.iter().map(|parameter| parameter.reference.clone()).collect();
        let implied = product::implied(device);
        let implied = implied.iter().filter_map(|parameter| product::parameter(device, &modules, parameter));
        result.parameters.extend(implied.filter(|parameter| !written.contains(&parameter.reference)));

        // ETS keeps what is said of an object while the parameters hide it.
        let mut hidden = Vec::new();
        let references = product::object_references(device, &modules);
        for (number, object) in &source.objects {
            let object = InactiveObject::from(object.clone());
            let Some(reference) = references.get(number) else {
                hidden.push((product::hidden_reference(device, &modules, *number), number.to_string(), object));
                continue;
            };
            self.report.links += object.memberships.len();
            result.objects.push(product::object(reference.clone(), &object, self.links(&object)));
        }

        for (id, object) in &source.inactive_objects {
            hidden.push((modules.reference(device, id), id.clone(), object.clone()));
        }
        for (reference, name, object) in hidden {
            match reference {
                Some(reference) => result.objects.push(product::object(reference, &object, self.links(&object))),
                None => self.report.notes.push(ExportNote::ObjectInactive { device: source.id.clone(), object: name }),
            }
        }
        result.modules = modules.into_ets();

        Ok(())
    }

    /// The identifiers of the group addresses of `object`.
    fn links(&self, object: &InactiveObject) -> Vec<String> {
        object.memberships.iter().map(|membership| self.nets[&membership.net].clone()).collect()
    }

    // ================================================================================
    // KNX/IP and keys
    // ================================================================================

    /// The connections for computers, with their passwords. `program` is the
    /// application program that declares them.
    fn interfaces(
        &mut self,
        source: &ProjectDevice,
        program: &str,
        is_on_own: bool,
        result: &mut EtsDevice,
    ) -> Result<()> {
        let mut interfaces: BTreeMap<u8, EtsInterface> = BTreeMap::new();
        for (number, declared) in &source.details.interfaces {
            let interface = interfaces.entry(*number).or_default();
            interface.labels = labels(&declared.labels);
            interface.links = declared.nets.iter().map(|net| self.nets[net].clone()).collect();
        }

        for user_id in self.password_users.get(source.id.as_str()).cloned().unwrap_or_default() {
            // There is a tunnel for every user but the one that manages.
            let is_of_user = |number: &u8| tunnel_user(source.ip.as_ref(), *number, is_on_own) == Some(user_id);
            let Some(number) = (1..=u8::MAX).find(is_of_user).filter(|_| user_id != MANAGEMENT) else { continue };

            let password =
                self.password(source, KeyScope::IpUser { interface: source.id.as_str().to_owned(), user_id })?;
            interfaces.entry(number).or_default().password = password;
        }

        result.interfaces.extend(interfaces.into_iter().map(|(number, mut interface)| {
            interface.number = number;
            interface.reference = format!("{program}_BI-{number}");
            interface
        }));

        Ok(())
    }

    /// The keys and passwords of a device. ETS takes one with a tool key for a
    /// device that is commissioned securely, so another one goes without the
    /// tool key that the store still has for it.
    fn credentials(&mut self, source: &ProjectDevice, remains: &DeviceRemains, result: &mut EtsDevice) -> Result<()> {
        let interface = || source.id.as_str().to_owned();
        result.authentication_code = self.password(source, KeyScope::IpInterface(interface()))?;
        result.management_password =
            self.password(source, KeyScope::IpUser { interface: interface(), user_id: MANAGEMENT })?;
        result.are_passwords_loaded = remains.are_passwords_loaded && self.has_passwords_of_import(source)?;

        // A tool key in the file says that the device is commissioned securely.
        // The project can have one from a time when it was. Services of KNX IP
        // Secure are only secured on a device that uses Data Secure as well.
        if !source.data_secure.is_enabled() {
            return Ok(());
        }
        let Some(keys) = self.store.keys() else { return Ok(()) };
        let id = KeyId { scope: KeyScope::Device(source.id.as_str().to_owned()), kind: KeyKind::ToolKey };
        let Some(record) = keys.read(&id, None)? else { return Ok(()) };
        let key = Secret::key(record.value.key16_ref().map_err(KeyStoreError::from)?);

        let state = self.store.state();
        let loaded = state.and_then(|state| state.programming(source.id.as_str())).map(|record| record.loaded_key);
        let is_loaded = match loaded {
            Some(LoadedKeyRecord::Key { fingerprint }) => fingerprint == record.metadata.fingerprint,
            Some(LoadedKeyRecord::None) => false,
            Some(LoadedKeyRecord::Unknown) | None => remains.is_tool_key_loaded,
        };
        if is_loaded {
            result.loaded_tool_key = Some(key.clone());
            let sender = match (source.serial, source.address) {
                (Some(serial), _) => Some(SenderIdentity::ManagedSerial(format_serial(&serial))),
                (None, address) => address.map(|address| SenderIdentity::UnmanagedAddress(address.to_string())),
            };
            result.sequence_number = state.zip(sender).and_then(|(state, sender)| state.last_sent(&sender));
        }
        result.tool_key = Some(key);

        Ok(())
    }

    /// Whether the code and the management password are still the ones that came
    /// with the import, and nothing was loaded since.
    fn has_passwords_of_import(&self, device: &ProjectDevice) -> Result<bool> {
        let record = self.store.state().and_then(|state| state.programming(device.id.as_str()));
        let was_loaded_here = record.is_some_and(|record| !record.is_imported);
        let Some(keys) = self.store.keys().filter(|_| !was_loaded_here) else { return Ok(false) };

        let interface = || device.id.as_str().to_owned();
        let code = KeyId { scope: KeyScope::IpInterface(interface()), kind: KeyKind::DeviceAuthenticationCode };
        let user = KeyScope::IpUser { interface: interface(), user_id: MANAGEMENT };
        let password = KeyId { scope: user, kind: KeyKind::IpPasswordHash };
        for id in [code, password] {
            if keys.read(&id, None)?.is_some_and(|record| record.metadata.origin != KeyOrigin::Imported) {
                return Ok(false);
            }
        }

        Ok(true)
    }

    /// The password in `scope` as it is typed. ETS makes the key from it, and
    /// does not take the key alone.
    fn password(&mut self, device: &ProjectDevice, scope: KeyScope) -> Result<Option<Secret>> {
        let kind = match scope {
            KeyScope::IpInterface(_) => KeyKind::DeviceAuthenticationCode,
            _ => KeyKind::IpPasswordHash,
        };
        let Some(record) = self.store.keys().map(|keys| keys.read(&KeyId { scope, kind }, None)).transpose()?.flatten()
        else {
            return Ok(None);
        };

        match &record.password {
            Some(password) => Ok(Some(Secret::password_with_key(secret_text(password), record.value.as_slice()))),
            None => {
                self.report.notes.push(ExportNote::PasswordUnknown { device: device.id.clone() });
                Ok(None)
            }
        }
    }
}

// ================================================================================
// Spellings
// ================================================================================

/// The main and the middle group of `address`.
fn ranges_of(address: GroupAddress) -> [GroupRange; 2] {
    let [high, _] = address.0;
    let (main, middle) = (high >> 3, high & 7);

    [None, Some(middle)].map(|middle| GroupRange::new(main, middle).expect("both are cut to their widths"))
}

/// Whether `id` was only made because something needs an identifier: `ga` and
/// `ga_12`. Another one says what it stands for, and is a name where there is
/// no other.
fn is_numbered(id: &str, kind: &str) -> bool {
    id.strip_prefix(kind)
        .is_some_and(|rest| rest.chars().all(|letter| letter.is_ascii_digit() || "-_".contains(letter)))
}

/// A date in a project can be without a time, but ETS writes one with every
/// date.
fn date_time(date: &str) -> String {
    if date.contains('T') { date.to_owned() } else { format!("{date}T00:00:00Z") }
}

fn labels(source: &Labels) -> EtsLabels {
    EtsLabels {
        name: source.name.clone(),
        description: source.description.clone(),
        comment: source.comment.clone(),
        completion: (source.completion != Completion::Undefined).then(|| spelled(source.completion.as_str())),
    }
}

/// `building_part` as `BuildingPart`: the values have the same names in both,
/// but for their spelling.
fn spelled(name: &str) -> String {
    name.split('_')
        .flat_map(|word| {
            let mut letters = word.chars();
            letters.next().map(|first| first.to_ascii_uppercase()).into_iter().chain(letters)
        })
        .collect()
}

/// The text that a credential is stored as.
fn secret_text(secret: &SecretBytes) -> &str {
    std::str::from_utf8(secret.as_slice()).expect("the key store is a text file")
}

fn digits(key: &str) -> Result<Secret> {
    Ok(Secret::key(&parse_key16(key)?))
}
