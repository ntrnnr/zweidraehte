//! Product loading and evaluation of authored project devices.

use super::product_configuration;
use super::rf_domain::RfDomains;
use crate::ErrorDetail;
use crate::error::{Error, Result, error_message};
use crate::{MaterializedDevice, Unkeyed};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use zweidraehte_download::profile::names_ip_router;
use zweidraehte_download::provider::{
    GroupFilterConfiguration, InstallationConfiguration, MembershipRole, NetSecurityPolicy, ObjectMembership,
    RfMultiTables, SecurityIntent, SegmentCouplerConfiguration, ToolManagedIpConfiguration, TopologyConfiguration,
};
use zweidraehte_ets_files::archive::{PackageCatalogSelector, PackageDigest, PackageStore};
use zweidraehte_ets_files::product::IpConfigurationMode;
use zweidraehte_ets_files::product::{ProductData, SelectedProduct};
use zweidraehte_ets_files::runtime::Device;
use zweidraehte_ets_files::runtime::configuration::{
    EffectiveComObject, ProductDptReference, ProductDptReferences, apply_configuration,
};
use zweidraehte_ets_files::schema::{ApplicationProgram, CouplerCapability, Knx};
use zweidraehte_project::{
    AuthoredProject, CouplerRoutingPolicy, Medium, MembershipRole as ProjectMembershipRole,
    NetSecurityPolicy as ProjectSecurityPolicy, ProductReference, ProjectDevice, ProjectDeviceId, ProjectStore,
    SegmentTopology,
};
use zweidraehte_proto::address::GroupAddress;
use zweidraehte_proto::com_object::ComObjectType;

#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct EvaluatedProjectDevice {
    pub id: ProjectDeviceId,
    pub resolved: MaterializedDevice<Unkeyed>,
    /// Protocol address to logical net identity, used to select group keys.
    pub net_ids: BTreeMap<GroupAddress, String>,
    pub warnings: Vec<String>,
}

/// One checked product selection, shared by all devices using its catalogue leaf.
/// Runtime edits belong to each device; cloning this handle never copies the
/// immutable document or its compilation metadata.
///
/// The application cannot be replaced independently of the selected product:
/// ```compile_fail,E0594
/// use zweidraehte_commissioning::ProjectProduct;
/// fn replace_application(product: &mut ProjectProduct) {
///     product.program().id = "another-application".into();
/// }
/// ```
#[derive(Debug, Clone)]
pub struct ProjectProduct {
    selected: Arc<SelectedProduct>,
}

impl ProjectProduct {
    /// Load the exact catalogue leaf pinned by one project device.
    ///
    /// The content digest selects immutable package bytes and `CatalogItem`
    /// selects the authoritative Product/Hardware2Program/AP chain within
    /// those bytes. No schema, Product or application selector is inferred
    /// from project-wide state.
    pub fn load(packages: &PackageStore, selector: &PackageCatalogSelector) -> Result<Self> {
        Ok(Self::new(packages.open(selector.package)?.load_product(selector)?))
    }

    /// Retain a selection validated by the ETS product boundary, including
    /// generated or loose XML assembled with `SelectedProduct::from_document`.
    pub fn new(selected: SelectedProduct) -> Self {
        Self { selected: Arc::new(selected) }
    }

    pub fn program(&self) -> &ApplicationProgram {
        self.selected.program()
    }

    pub fn product(&self) -> &ProductData {
        self.selected.product()
    }

    pub fn document(&self) -> &Knx {
        self.selected.document()
    }
}

/// Load only the product definitions needed by one already-resolved project
/// operation.
///
/// Equal package/catalogue selectors are parsed once even when several
/// project devices instantiate the same product.
impl ProjectProduct {
    pub fn load_for<'a>(
        store: &ProjectStore,
        ids: impl IntoIterator<Item = &'a ProjectDeviceId>,
    ) -> Result<BTreeMap<ProjectDeviceId, ProjectProduct>> {
        Self::load_for_with_progress(store, ids, |_, _, _| {})
    }

    /// Observe each device selection, including reuse of a parsed product.
    pub fn load_for_with_progress<'a>(
        store: &ProjectStore,
        ids: impl IntoIterator<Item = &'a ProjectDeviceId>,
        progress: impl FnMut(&ProjectDeviceId, usize, usize),
    ) -> Result<BTreeMap<ProjectDeviceId, ProjectProduct>> {
        ProductCache::default().load(store.authored(), ids, progress)
    }
}

/// Keep package acquisition identical for operations and repeated draft status
/// refreshes. The cache owns shared immutable selections, never runtime edits.
#[derive(Debug, Clone, Default)]
pub(super) struct ProductCache(BTreeMap<(PathBuf, PackageCatalogSelector), ProjectProduct>);

impl ProductCache {
    pub(super) fn load<'a>(
        &mut self,
        project: &AuthoredProject,
        ids: impl IntoIterator<Item = &'a ProjectDeviceId>,
        mut progress: impl FnMut(&ProjectDeviceId, usize, usize),
    ) -> Result<BTreeMap<ProjectDeviceId, ProjectProduct>> {
        let ids: Vec<_> = ids.into_iter().collect();

        if ids.is_empty() {
            return Ok(BTreeMap::new());
        }

        let directory = project.package_store_directory().ok_or_else(|| Error::NoPackageStore)?;
        let package_store = PackageStore::new(&directory);
        let mut products = BTreeMap::new();

        for (index, id) in ids.iter().copied().enumerate() {
            progress(id, index, ids.len());

            let device = project.devices.get(id).ok_or_else(|| Error::UnknownDevice(id.clone()))?;
            let ProductReference::Package { package, catalog_item } = &device.product;

            let selector = PackageCatalogSelector {
                package: PackageDigest::from_bytes(*package.as_bytes()),
                catalog_item_id: catalog_item.clone(),
            };
            let key = (directory.clone(), selector);

            let product = match self.0.get(&key) {
                Some(product) => product.clone(),
                None => {
                    let product = ProjectProduct::load(&package_store, &key.1)?;
                    self.0.insert(key, product.clone());

                    product
                }
            };

            products.insert(id.clone(), product);
        }

        Ok(products)
    }

    /// Load the products of `ids` as far as they load. The second map has the
    /// reason of each device without one.
    pub(super) fn load_available(
        &mut self,
        project: &AuthoredProject,
        ids: &BTreeSet<ProjectDeviceId>,
        mut progress: impl FnMut(&ProjectDeviceId, usize, usize),
    ) -> (BTreeMap<ProjectDeviceId, ProjectProduct>, UnavailableProducts) {
        let mut products = BTreeMap::new();
        let mut unavailable = BTreeMap::new();

        for (index, id) in ids.iter().enumerate() {
            progress(id, index, ids.len());

            match self.load(project, [id], |_, _, _| {}) {
                Ok(product) => products.extend(product),
                Err(error) => _ = unavailable.insert(id.clone(), error_message(&error)),
            }
        }

        (products, unavailable)
    }
}

/// Devices whose package did not load, each with the reason.
pub(super) type UnavailableProducts = BTreeMap<ProjectDeviceId, String>;

impl ProjectProduct {
    /// Load products for every active device in the project.
    ///
    /// For an operation with a known device scope, use [`ProjectProduct::load_for`] with
    /// the selected device IDs. [`crate::ProjectOperationInputs::load`] acquires the
    /// inputs for a scoped programming operation.
    pub fn load_active(store: &ProjectStore) -> Result<BTreeMap<ProjectDeviceId, ProjectProduct>> {
        let ids = store
            .authored()
            .devices
            .values()
            .filter(|device| device.is_on_bus())
            .map(|device| device.id.clone())
            .collect::<Vec<_>>();
        ProjectProduct::load_for(store, &ids)
    }
}

/// Apply project parameter/object overrides over product and visible-ref
/// values, then produce the existing format-neutral download model.
impl ProjectProduct {
    /// Evaluate the device with the PL110 repeater and RF Multi peers from its
    /// project topology. [`PlacedDevice::pl_repeater_in_domain`] determines whether
    /// the PL110 domain contains a repeater. `rf_domains` supplies the peer links
    /// and acknowledgement slots used for RF Multi tables.
    pub(crate) fn evaluate(
        &self,
        project: &AuthoredProject,
        project_device: &ProjectDevice,
        pl_repeater_in_domain: bool,
        rf_domains: &RfDomains,
    ) -> Result<EvaluatedProjectDevice> {
        let product = self.product();
        validate_data_secure_capability(project_device, product)?;

        let placed = PlacedDevice::new(project, project_device);
        let mut topology = placed.topology_configuration(product, pl_repeater_in_domain)?;
        topology.rf_multi = rf_domains.tables(project, project_device, self)?;

        let mut object_memberships = Vec::new();
        let mut net_security = BTreeMap::new();
        let mut net_ids = BTreeMap::new();

        for object in project_device.objects.values() {
            for membership in &object.memberships {
                let net = project.nets.get(&membership.net).ok_or_else(|| Error::UnknownNet(membership.net.clone()))?;
                object_memberships.push(ObjectMembership {
                    group_address: net.address,
                    com_object: object.com_object,
                    role: match membership.role {
                        ProjectMembershipRole::Primary => MembershipRole::Primary,
                        ProjectMembershipRole::Additional => MembershipRole::Additional,
                    },
                });

                let effective_security =
                    project.effective_net_security(&net.id).expect("the membership net was found in this project");
                net_security.insert(net.address, match effective_security {
                    ProjectSecurityPolicy::Plain => NetSecurityPolicy::Plain,
                    ProjectSecurityPolicy::Authentication => NetSecurityPolicy::Authentication,
                    ProjectSecurityPolicy::AuthenticationConfidentiality => {
                        NetSecurityPolicy::AuthenticationConfidentiality
                    }
                    ProjectSecurityPolicy::Automatic => {
                        unreachable!("effective net security never remains automatic")
                    }
                });
                net_ids.insert(net.address, membership.net.to_string());
            }
        }

        let settings = product_configuration(project_device);

        // Translated `InitialValue`s are the defaults of untouched references,
        // so the project's language selects stored text such as weekday names.
        // TODO: record initial values in the project when a device is added;
        // a later language change then would not
        // alter an existing device's untouched texts.
        let mut device = Device::from_product(self.selected.clone(), None, project.language.as_deref());
        apply_configuration(&mut device, &settings)?;

        let configuration = InstallationConfiguration {
            individual_address: project_device.address.ok_or_else(|| Error::NoAddress(project_device.id.clone()))?,
            object_memberships,
            topology,
            max_apdu: project_device.max_apdu,
            security: SecurityIntent {
                serial_number: project_device.serial,
                data_secure_enabled: project_device.data_secure.is_enabled(),
                net_security,
            },
        };
        let resolved = MaterializedDevice::from_evaluated(device.evaluate(&settings.objects)?, configuration)?;

        let mut warnings = Vec::new();

        if placed.ip_side_left(
            names_ip_router(product.mask_version_id()),
            product.hardware_ip_enabled(),
            &product.programming_options().ip_configuration().value,
        ) {
            warnings.push(format!(
                "device `{}` has a KNX/IP side, but neither a KNX/IP line nor IP configuration: its IP side is not loaded",
                project_device.id
            ));
        }

        for object in resolved.com_objects() {
            let flags = object.flags;

            // Product objects omitted from the project have no authored links or
            // overrides. Their default T/R/I flags do not create a half-defined
            // association; they simply remain unlinked in the generated tables.
            // The same holds for an object with overrides but without a link.
            let Some(authored) = project_device.objects.get(&object.number) else { continue };
            let is_linked = !authored.memberships.is_empty();

            let primary_count = {
                authored
                    .memberships
                    .iter()
                    .filter(|membership| membership.role == ProjectMembershipRole::Primary)
                    .count()
            };
            let sends = flags.transmission_enable() || flags.read_enable() || flags.read_on_init();
            if sends && is_linked && primary_count != 1 {
                return Err(Error::InvalidProject(ErrorDetail::new(format!(
                    "device `{}`, object {} has effective T/R/I traffic but no unique primary association",
                    project_device.id, object.number
                ))));
            }

            if flags.read_on_init() && !flags.update_enable() {
                warnings.push(format!(
                    "device `{}`, object {} enables read-on-init without update and cannot consume the response",
                    project_device.id, object.number
                ));
            }

            if !flags.communication_enable()
                && (flags.read_enable()
                    || flags.write_enable()
                    || flags.transmission_enable()
                    || flags.update_enable()
                    || flags.read_on_init())
            {
                warnings.push(format!(
                    "device `{}`, object {} has inert traffic flags because communication is disabled",
                    project_device.id, object.number
                ));
            }

            for membership in &authored.memberships {
                let net = &project.nets[&membership.net];

                // TODO: objects of different sizes on a net without a DPT go
                // unnoticed, as each object is checked against the net only.
                let Some(dpt) = &net.dpt else { continue };

                let Err(conflict) = check_dpt(dpt, object.datapoint_type.as_deref(), object.object_type) else {
                    continue;
                };
                let message =
                    format!("device `{}`, object {}, net `{}`: {conflict}", project_device.id, object.number, net.id);

                // A scene number (17) reaches an object that takes a scene
                // control (18). Installations rely on such links, so what the
                // devices make of the value is left to the operator.
                match conflict {
                    DptConflict::Meaning(_) => warnings.push(message),
                    DptConflict::Unusable(_) => return Err(Error::InvalidProject(ErrorDetail::new(message))),
                }
            }
        }

        Ok(EvaluatedProjectDevice { id: project_device.id.clone(), resolved, net_ids, warnings })
    }

    /// The active objects of `project_device` with their effective flags:
    /// its parameters evaluated, without building its image.
    pub(super) fn active_objects(
        &self,
        project: &AuthoredProject,
        project_device: &ProjectDevice,
    ) -> Result<Vec<EffectiveComObject>> {
        let settings = product_configuration(project_device);
        let mut device = Device::from_product(self.selected.clone(), None, project.language.as_deref());
        apply_configuration(&mut device, &settings)?;

        Ok(device.evaluate(&settings.objects)?.objects().to_vec())
    }
}

// ================================================================================
// A device in its project
// ================================================================================

/// A project device together with its placement and surrounding topology.
///
/// A device's own entry does not say which domain it is in, whether its
/// line has a KNX/IP line above it, or which devices sit behind it. Those
/// are the project's to say about it, and every question here needs both.
#[derive(Clone, Copy)]
pub struct PlacedDevice<'a> {
    pub(super) project: &'a AuthoredProject,
    pub(super) device: &'a ProjectDevice,
}

impl<'a> PlacedDevice<'a> {
    pub fn new(project: &'a AuthoredProject, device: &'a ProjectDevice) -> Self {
        Self { project, device }
    }

    /// Whether a PL110 repeater is in `device`'s domain: a project device on a
    /// PL110 segment with the same domain address whose hardware repeats,
    /// `device` itself included. Devices without a loaded product count as no
    /// repeater.
    pub fn pl_repeater_in_domain(&self, products: &BTreeMap<ProjectDeviceId, ProjectProduct>) -> bool {
        let Self { project, device } = *self;
        let pl_domain = |candidate: &ProjectDevice| {
            project
                .segment_around(candidate)
                .filter(|segment| segment.medium == Medium::Pl110)
                .map(|segment| segment.domain)
        };

        let Some(domain) = pl_domain(device) else { return false };

        project.devices.values().filter(|candidate| pl_domain(candidate) == Some(domain)).any(|candidate| {
            products.get(&candidate.id).and_then(|product| product.product().hardware_power_line_repeater())
                == Some(true)
        })
    }

    pub(super) fn topology_configuration(
        &self,
        product: &ProductData,
        pl_repeater_in_domain: bool,
    ) -> Result<TopologyConfiguration> {
        let Self { project, device: project_device } = *self;

        let filter_failure = |error| {
            Error::InvalidProject(ErrorDetail::new(format!(
                "could not derive group filter for `{}`: {error}",
                project_device.id
            )))
        };

        let group_filter = match (project_device.coupler_role(), project_device.routing) {
            // The coupler of a sub-segment has a device address and no routing
            // policy, and it filters all the same (AN195). Any other device
            // couples nothing and gets no filter.
            (None, None) => project
                .coupled_addresses(&project_device.id)
                .map_err(filter_failure)?
                .map(|addresses| GroupFilterConfiguration { policy: CouplerRoutingPolicy::Filter, addresses }),
            (None, Some(_)) => {
                return Err(Error::InvalidProject(ErrorDetail::new(format!(
                    "device `{}` declares group routing but is not an address-zero topology coupler",
                    project_device.id
                ))));
            }
            (Some(_), None) => {
                return Err(Error::InvalidProject(ErrorDetail::new(format!(
                    "topology coupler `{}` has no group-routing policy",
                    project_device.id
                ))));
            }
            (Some(_), Some(policy)) => {
                let addresses = match policy {
                    CouplerRoutingPolicy::Filter => project
                        .coupler_filter_addresses(&project_device.id)
                        .map_err(filter_failure)?
                        .ok_or_else(|| {
                            Error::InvalidProject(ErrorDetail::new(format!(
                                "filtering coupler `{}` produced no group-filter configuration",
                                project_device.id
                            )))
                        })?,
                    CouplerRoutingPolicy::RouteAll | CouplerRoutingPolicy::BlockAll => BTreeSet::new(),
                };

                Some(GroupFilterConfiguration { policy, addresses })
            }
        };

        // PL110 and RF use an open-medium network-management phase. KNX/IP's
        // routing multicast address instead belongs to the standard Parameter
        // Object overlay and must never be sent through the open-medium
        // domain-address services.
        // The domain is the device's segment's: a sub-segment has its own.
        let segment = project.segment_around(project_device).ok_or_else(|| {
            Error::InvalidProject(ErrorDetail::new(format!(
                "device `{}` is on no unique authored segment",
                project_device.id
            )))
        })?;
        let segment_coupler = self.segment_coupler_configuration(&segment, product.coupler_capabilities())?;

        let domain_address = match segment.domain {
            Some(domain @ (zweidraehte_project::DomainAddress::Pl(_) | zweidraehte_project::DomainAddress::Rf(_))) => {
                Some(domain)
            }
            Some(zweidraehte_project::DomainAddress::Ip(_)) | None => None,
        };

        let ip = self.ip_configuration(
            names_ip_router(product.mask_version_id()),
            product.hardware_ip_enabled(),
            product.programming_options().ip_configuration().value,
        )?;

        // The product's `AdditionalAddressesCount` is the number of slots
        // in PID 53. The download fills that many slots and drops whatever
        // does not fit, so a project with more addresses than slots would
        // load without some of them, and a tunnel bound to a dropped
        // address would never open. Refuse such a project here, before any
        // bus access, rather than load a device that differs from it.
        if let Some(ip) = &ip {
            let capacity = product.programming_options().additional_addresses_count().value;

            if ip.additional_individual_addresses.len() > capacity as usize {
                return Err(Error::InvalidProject(ErrorDetail::new(format!(
                    "device `{}` declares {} additional addresses, but its product holds {capacity}",
                    self.device.id,
                    ip.additional_individual_addresses.len(),
                ))));
            }
        }

        Ok(TopologyConfiguration {
            domain_address,
            group_filter,
            ip,
            pl_repeater_in_domain,
            pl_repeater: product.hardware_power_line_repeater().unwrap_or(false),
            // Hardware that can retransmit is told the project's switch; other
            // hardware is told nothing.
            rf_retransmitter: product
                .hardware_rf_retransmitter()
                .unwrap_or(false)
                .then_some(project_device.rf.retransmitter),
            segment_coupler,
            // Read off the other devices of its RF domain ([`RfDomains`]).
            rf_multi: RfMultiTables::default(),
        })
    }

    /// Whether `project_device` has a KNX/IP side the tool would configure,
    /// but the project says nothing of it.
    ///
    /// A device without a KNX/IP line (a KNXnet/IP router below a line that
    /// is not one, an interface on twisted pair) may declare its IP
    /// configuration. Where it declares none, it is loaded without it and
    /// keeps whatever IP configuration it has. That is a warning, not a
    /// refusal: a project drafted around this one device has no line above
    /// it to say more.
    pub(super) fn ip_side_left(
        &self,
        router: bool,
        hardware_ip_enabled: Option<bool>,
        mode: &IpConfigurationMode,
    ) -> bool {
        let Self { project, device: project_device } = *self;

        self.has_ip_side(router, hardware_ip_enabled)
            && *mode == IpConfigurationMode::Tool
            && project_device.ip.is_none()
            && project.ip_line_of(project_device).is_none()
    }

    /// Whether `project_device` has a KNX/IP side.
    ///
    /// See [`has_ip_side`]; `router` is whether its mask is a KNXnet/IP
    /// router's.
    fn has_ip_side(&self, router: bool, hardware_ip_enabled: Option<bool>) -> bool {
        self.device.medium.is_some_and(|medium| ip_side(medium, router, hardware_ip_enabled))
    }

    /// The standard IP configuration the tool gives `project_device`, if any.
    ///
    /// Whether the device has a KNX/IP side at all is [`Self::has_ip_side`].
    /// The KNX/IP line of that side, where it has one (its own line, or for
    /// the KNXnet/IP router that couples a line the line above), has the
    /// routing multicast address and the project's identifier; the device
    /// declares the rest. A device without such a line, such as a KNXnet/IP
    /// interface on twisted pair, takes the standard routing multicast
    /// address and project and installation 0. Whether the tool or the
    /// product's own parameters configure the side is the product's to say
    /// (`mode`).
    ///
    /// Hardware that does not say it is IP-enabled (`hardware_ip_enabled`) has
    /// no IP side to configure, whatever its program's mask: a tool manages no
    /// configuration for it, and the engine is handed none. Such a product
    /// declares no IP fields.
    // TODO: a project-wide routing multicast address, for a device without
    // a KNX/IP line in a project that has one with another address.
    fn ip_configuration(
        &self,
        router: bool,
        hardware_ip_enabled: Option<bool>,
        mode: IpConfigurationMode,
    ) -> Result<Option<ToolManagedIpConfiguration>> {
        let Self { project, device: project_device } = *self;
        let invalid = |message: String| Error::InvalidProject(ErrorDetail::new(message));
        let id = &project_device.id;

        let ip_line = project.ip_line_of(project_device);

        let authored = |project_installation_id, routing_multicast_address| {
            project_device.ip.as_ref().map(|device| ToolManagedIpConfiguration {
                project_installation_id,
                assignment: device.assignment,
                routing_multicast_address,
                multicast_ttl: device.multicast_ttl,
                friendly_name: device.friendly_name.clone(),
                additional_individual_addresses: device.additional_individual_addresses.clone(),
                security: device.security.clone(),
                password_users: device.password_users.clone(),
            })
        };

        let authored = match ip_line {
            Some(zweidraehte_project::LineTopology {
                domain: Some(zweidraehte_project::DomainAddress::Ip(routing_multicast_address)),
                ip: Some(line),
                ..
            }) => authored(line.project_installation_id, routing_multicast_address),
            Some(_) => {
                return Err(invalid(format!("device `{id}` has inconsistent KNX/IP line and device configuration")));
            }
            None => {
                let zweidraehte_project::DomainAddress::Ip(standard) = zweidraehte_project::STANDARD_ROUTING_MULTICAST
                else {
                    unreachable!("the standard routing multicast address is a KNX/IP domain");
                };
                let unnumbered = zweidraehte_project::ProjectInstallationId::new(0, 0).expect("0.0 is in range");

                authored(unnumbered, standard)
            }
        };

        // Any other coupler below a KNX/IP line has no KNX/IP side: its
        // product has no object to take a configuration.
        if !self.has_ip_side(router, hardware_ip_enabled) {
            return match (authored, hardware_ip_enabled) {
                (Some(_), Some(false)) => Err(invalid(format!(
                    "device `{id}` declares IP configuration, but its product's hardware is not IP-enabled"
                ))),
                (Some(_), _) => {
                    Err(invalid(format!("device `{id}` declares IP configuration, but its product has no KNX/IP side")))
                }
                (None, _) => Ok(None),
            };
        }

        // Without a KNX/IP line the project may leave the IP side as it
        // is ([`Self::ip_side_left`]).
        if authored.is_none() && ip_line.is_none() {
            return Ok(None);
        }

        match (mode, authored) {
            (IpConfigurationMode::Tool, Some(authored)) => Ok(Some(authored)),
            (IpConfigurationMode::Tool, None) => {
                Err(invalid(format!("tool-managed KNX/IP product `{id}` needs complete authored IP configuration")))
            }
            (IpConfigurationMode::Custom, None) => Ok(None),
            (IpConfigurationMode::Custom, Some(_)) => Err(invalid(format!(
                "KNX/IP product `{id}` declares IPConfig=Custom; configure its manufacturer parameters instead of the standard IP fields"
            ))),
            (IpConfigurationMode::Unknown(value), _) => {
                Err(invalid(format!("KNX/IP product `{id}` declares unknown IPConfig value `{value}`")))
            }
        }
    }

    /// Collect the individual addresses that a subsegment coupler must forward,
    /// including its own address. Return `None` if `project_device` is not the
    /// declared coupler.
    ///
    /// Require the product's `SegmentCoupler` capability before configuring a
    /// subsegment. Without it, the secondary router object can be absent, causing
    /// programming to fail after the coupler has already been unloaded.
    // TODO: the devices' additional addresses too, once the project model
    // has them.
    fn segment_coupler_configuration(
        &self,
        segment: &SegmentTopology,
        capabilities: &[CouplerCapability],
    ) -> Result<Option<SegmentCouplerConfiguration>> {
        let Self { project, device: project_device } = *self;

        if segment.at.is_main() || segment.router.as_ref() != Some(&project_device.id) {
            return Ok(None);
        }

        if !capabilities.contains(&CouplerCapability::SegmentCoupler) {
            return Err(Error::InvalidProject(ErrorDetail::new(format!(
                "device `{}` is the coupler of sub-segment {}, but its product cannot be a segment coupler",
                project_device.id, segment.at
            ))));
        }

        let addresses = project
            .devices
            .values()
            .filter(|device| device.place == Some(segment.at))
            .filter_map(|device| device.address)
            .map(|address| address.device())
            .collect();

        Ok(Some(SegmentCouplerConfiguration { addresses }))
    }
}

fn validate_data_secure_capability(project_device: &ProjectDevice, product: &ProductData) -> Result<()> {
    if project_device.data_secure.is_enabled() && !product.supports_data_secure() {
        return Err(Error::InvalidProject(ErrorDetail::new(format!(
            "device `{}` enables Data Secure, but product `{}` does not support it",
            project_device.id,
            product.id()
        ))));
    }
    Ok(())
}

/// Why a net and an object do not go together. Each has the reason in English.
/// Exhaustive by design: a value either arrives or it does not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DptConflict {
    /// The value has the size of the object, but the product takes it for
    /// something else.
    Meaning(String),
    /// The value does not fit the object, or nobody can tell.
    Unusable(String),
}

impl core::fmt::Display for DptConflict {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (Self::Meaning(reason) | Self::Unusable(reason)) = self;
        formatter.write_str(reason)
    }
}

/// Check that a net of data type `net` can be linked with an object: one of
/// `object_type`, for which the product says `product`, if anything.
pub fn check_dpt(
    net: &str,
    product: Option<&str>,
    object_type: ComObjectType,
) -> core::result::Result<(), DptConflict> {
    use DptConflict::{Meaning, Unusable};

    let net = canonical_dpt(net).ok_or_else(|| Unusable(format!("invalid net DPT `{net}`")))?;

    let references = product
        .map(|product| {
            ProductDptReferences::parse(product).ok_or_else(|| Unusable(format!("unknown product DPT `{product}`")))
        })
        .transpose()?;
    let is_accepted =
        references.is_none_or(|references| references.accepts(ProductDptReference { main: net.0, subtype: net.1 }));
    let other_type =
        || format!("net DPT main type is incompatible with effective product DPT `{}`", product.unwrap_or_default());

    // Without a size of its own the type fits an object of any size, and only
    // what the product says of the object is left to go by.
    let Some(expected_bits) = dpt_payload_bits(net.0) else {
        return if is_accepted { Ok(()) } else { Err(Unusable(other_type())) };
    };

    let actual_bits = match object_type {
        ComObjectType::Uint1 => 1,
        ComObjectType::Uint2 => 2,
        ComObjectType::Uint3 => 3,
        ComObjectType::Uint4 => 4,
        ComObjectType::Uint5 => 5,
        ComObjectType::Uint6 => 6,
        ComObjectType::Uint7 => 7,
        other => other.size_in_bytes().0 * 8,
    };
    if expected_bits != actual_bits {
        return Err(Unusable(format!("DPT needs {expected_bits} bits but the effective object has {actual_bits}")));
    }

    if is_accepted { Ok(()) } else { Err(Meaning(other_type())) }
}

fn canonical_dpt(value: &str) -> Option<(u16, Option<u16>)> {
    match value.split_once('.') {
        Some((main, sub)) => Some((main.parse().ok()?, Some(sub.parse().ok()?))),
        None => Some((value.parse().ok()?, None)),
    }
}

/// How many bits a value of `dpt` has, for a data type spelled as in a
/// project, such as `9.001` or `9`. `None` for one whose size is not known here.
pub fn dpt_bits(dpt: &str) -> Option<usize> {
    dpt_payload_bits(canonical_dpt(dpt)?.0)
}

/// The size that all the subtypes of a main type have in common, by the
/// standard for datapoint types.
///
/// Texts of any length (24 and 28) have none, and neither has a type of a
/// manufacturer (from 60000 on).
fn dpt_payload_bits(main: u16) -> Option<usize> {
    Some(match main {
        1 => 1,
        2 | 23 => 2,
        31 => 3,
        3 => 4,
        4..=6 | 17 | 18 | 20 | 21 | 25 | 26 | 236 | 238 => 8,
        7..=9 | 22 | 200..=202 | 204 | 207 | 211 | 217 | 234 | 237 | 239 | 244 | 246 => 16,
        10 | 11 | 30 | 203 | 205 | 206 | 209 | 223 | 225 | 232 | 240 | 250 | 254 => 24,
        12..=15 | 27 | 210 | 214 | 220 | 231 | 241 | 253 | 276..=284 => 32,
        215 | 216 | 218 | 248 | 252 => 40,
        212 | 219 | 221 | 222 | 224 | 229 | 235 | 242 | 245 | 249 | 251 | 274 => 48,
        271 | 272 => 56,
        19 | 29 | 213 | 230 | 243 | 255 | 273 | 275 => 64,
        265 | 268 => 72,
        247 | 257 | 266 | 267 => 96,
        16 | 269 => 112,
        256 | 285 => 128,
        270 => 160,
        _ => return None,
    })
}

/// Whether a device of the mask `mask_version` on a line of `medium` has a
/// KNX/IP side.
///
/// Its mask can promise one: a device on a KNX/IP line has one, and so has the
/// KNXnet/IP router, whose mask is a twisted-pair mask with KNX/IP on its other
/// side. Its hardware can say so too (`hardware_ip_enabled`), whatever the mask:
/// a KNXnet/IP interface on twisted pair runs a plain twisted-pair mask. Hardware
/// that says it is not IP-enabled has no IP side, whatever its mask; loose
/// application XML binds no hardware and has the side its mask promises.
pub fn has_ip_side(medium: Medium, mask_version: &str, hardware_ip_enabled: Option<bool>) -> bool {
    ip_side(medium, names_ip_router(mask_version), hardware_ip_enabled)
}

fn ip_side(medium: Medium, router: bool, hardware_ip_enabled: Option<bool>) -> bool {
    hardware_ip_enabled.unwrap_or(medium == Medium::Ip || router)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::product::check_dpt;

    /// A KNXnet/IP router sits on the line it serves and takes its IP
    /// side from the KNX/IP line above. Its product decides who configures
    /// it, as on a KNX/IP line; a coupler of any other product has no such
    /// side to configure.
    #[test]
    fn a_router_below_an_ip_line_is_configured_from_that_line() {
        const PRODUCT: &str = concat!(
            "product package:\"sha256:0000000000000000000000000000000000000000000000000000000000000000\" ",
            "catalog_item \"coupler\"",
        );

        let project = AuthoredProject::parse(format!(
            r#"area 1 floor {{
    line 0 main {{
        medium ip
        domain "224.0.23.12"
        project_installation_id 42.3
    }}
    line 1 served {{
        medium tp1
        device router {{
            {PRODUCT}
            address 1.1.0
            routing filter
            ip_assignment dhcp
            multicast_ttl 16
            friendly_name "Line router"
        }}
    }}
    line 2 bare {{
        medium tp1
        device coupler {{
            {PRODUCT}
            address 1.2.0
            routing filter
        }}
    }}
}}"#
        ))
        .expect("the project parses");
        let refusal = |device: &str, router, mode| {
            PlacedDevice::new(&project, &project.devices[device])
                .ip_configuration(router, None, mode)
                .expect_err("the configuration is refused")
                .to_string()
        };

        let configured = PlacedDevice::new(&project, &project.devices["router"])
            .ip_configuration(true, None, IpConfigurationMode::Tool)
            .expect("the router's configuration is consistent")
            .expect("the tool configures the router");

        assert_eq!(configured.routing_multicast_address, [224, 0, 23, 12]);
        assert_eq!(configured.project_installation_id.encode(), 0x02a3);
        assert_eq!(configured.friendly_name, "Line router");

        // A product that configures its IP side by its own parameters
        // takes no standard fields, and a product whose mask is no router's
        // and whose hardware does not say otherwise has no IP side at all.
        assert!(refusal("router", true, IpConfigurationMode::Custom).contains("IPConfig=Custom"));
        assert!(refusal("router", false, IpConfigurationMode::Tool).contains("has no KNX/IP side"));

        // Without the fields a router is incomplete, where any other
        // coupler below the KNX/IP line is simply none of its devices.
        assert!(refusal("coupler", true, IpConfigurationMode::Tool).contains("needs complete authored IP"));

        let plain = PlacedDevice::new(&project, &project.devices["coupler"]).ip_configuration(
            false,
            None,
            IpConfigurationMode::Tool,
        );

        assert!(matches!(plain, Ok(None)));

        // Hardware that is not IP-enabled has no IP side under a router's
        // mask either: it needs no fields and must not have them.
        let bare = |device: &str| {
            PlacedDevice::new(&project, &project.devices[device]).ip_configuration(
                true,
                Some(false),
                IpConfigurationMode::Tool,
            )
        };

        assert!(matches!(bare("coupler"), Ok(None)));
        assert!(bare("router").expect_err("fields without an IP side").to_string().contains("not IP-enabled"));
    }

    /// A router the tool would configure is named when no KNX/IP line
    /// above it says how; one below such a line, or one its own
    /// parameters configure, is not.
    #[test]
    fn a_router_below_no_ip_line_is_loaded_without_its_ip_side() {
        let project = |main: &str| {
            AuthoredProject::parse(format!(
                r#"area 1 floor {{
    line 0 main {{
        {main}
    }}
    line 1 served {{
        medium tp1
        device router {{
            product package:"sha256:0000000000000000000000000000000000000000000000000000000000000000" catalog_item "coupler"
            address 1.1.0
            routing filter
        }}
    }}
}}"#
            ))
            .expect("the project parses")
        };
        let below_tp = project("medium tp1");
        let below_ip = project(
            r#"medium ip
        domain "224.0.23.12"
        project_installation_id 42.3"#,
        );
        let left = |project: &AuthoredProject, router, hardware, mode| {
            PlacedDevice::new(project, &project.devices["router"]).ip_side_left(router, hardware, &mode)
        };

        assert!(left(&below_tp, true, Some(true), IpConfigurationMode::Tool));
        assert!(!left(&below_ip, true, Some(true), IpConfigurationMode::Tool));
        assert!(!left(&below_tp, true, Some(true), IpConfigurationMode::Custom));
        assert!(!left(&below_tp, true, Some(false), IpConfigurationMode::Tool));
        assert!(!left(&below_tp, false, None, IpConfigurationMode::Tool));
    }

    /// A KNXnet/IP interface on a twisted-pair line runs a plain
    /// twisted-pair mask; its hardware says it has a KNX/IP side. Without
    /// a KNX/IP line it takes the standard routing multicast address and
    /// project and installation 0, and may leave its IP side as it is.
    #[test]
    fn an_ip_enabled_interface_on_twisted_pair_has_an_ip_side_without_a_line() {
        let project = AuthoredProject::parse(
            r#"area 1 floor {
    line 0 main {
        medium tp1
        device interface {
            product package:"sha256:0000000000000000000000000000000000000000000000000000000000000000" catalog_item "interface"
            address 1.0.1
            ip_assignment fixed
            ip_address "192.0.2.5"
            subnet_mask "255.255.255.0"
            default_gateway "192.0.2.1"
            multicast_ttl 16
            friendly_name "Bench interface"
            additional_address 1.0.2
            ip_device_management secure
            ip_tunnelling secure
            ip_password_user 1
            ip_password_user 2
            ip_tunnelling_user 2 1
        }
        device bare {
            product package:"sha256:0000000000000000000000000000000000000000000000000000000000000000" catalog_item "interface"
            address 1.0.3
        }
    }
}"#,
        )
        .expect("the project parses");
        let placed = |device: &str| PlacedDevice::new(&project, &project.devices[device]);

        let configured = placed("interface")
            .ip_configuration(false, Some(true), IpConfigurationMode::Tool)
            .expect("the interface's configuration is consistent")
            .expect("the tool configures the interface");

        assert_eq!(configured.routing_multicast_address, [224, 0, 23, 12]);
        assert_eq!(configured.project_installation_id.encode(), 0);
        assert_eq!(configured.additional_individual_addresses.len(), 1);
        let security = configured.security.expect("the interface is secured");
        assert_eq!(security.multicast_latency_tolerance_ms, 2000);
        assert_eq!(security.sync_latency_fraction, 26);

        // Its hardware decides: the same mask on hardware that is not
        // IP-enabled, or loose XML of a twisted-pair mask, has no IP side.
        let refused = placed("interface")
            .ip_configuration(false, None, IpConfigurationMode::Tool)
            .expect_err("a twisted-pair mask alone has no IP side");
        assert!(refused.to_string().contains("has no KNX/IP side"));

        // An interface the project says nothing of keeps its IP side.
        assert!(matches!(placed("bare").ip_configuration(false, Some(true), IpConfigurationMode::Tool), Ok(None)));
        assert!(placed("bare").ip_side_left(false, Some(true), &IpConfigurationMode::Tool));
        assert!(!placed("interface").ip_side_left(false, Some(true), &IpConfigurationMode::Tool));
    }

    #[test]
    fn product_cache_shares_exact_selectors_and_rejects_changed_leaves() {
        let fixture = crate::tests::secure_fixture();
        let directory = tempfile::tempdir().expect("project directory");
        let path = directory.path().join("project.knx");
        std::fs::write(&path, fixture.project.source()).expect("source");

        let store = ProjectStore::open(&path).expect("project");
        let project = store.authored();

        let id = ProjectDeviceId::new("receiver").expect("literal is an identifier");
        let ProductReference::Package { package, catalog_item } = &project.devices[&id].product;

        let selector = PackageCatalogSelector {
            package: PackageDigest::from_bytes(*package.as_bytes()),
            catalog_item_id: catalog_item.clone(),
        };
        let mut cache = ProductCache(BTreeMap::from([(
            (project.package_store_directory().expect("store path"), selector),
            fixture.products[&id].clone(),
        )]));

        let first = cache.load(project, project.devices.keys(), |_, _, _| {}).expect("cached selections");

        let second = cache.load(project, project.devices.keys(), |_, _, _| {}).expect("next refresh");
        assert!(Arc::ptr_eq(&first[&id].selected, &second["sender"].selected));

        // Equal application IDs do not authorize reuse under another leaf or
        // digest. With no archive behind the new selector, acquisition fails.
        let changed = project
            .reparse(project.source().replace("catalog_item \"switch\"", "catalog_item \"other\""))
            .expect("different leaf");

        assert!(cache.load(&changed, [&id], |_, _, _| {}).is_err());

        let changed =
            project.reparse(project.source().replace(&"0".repeat(64), &"1".repeat(64))).expect("different digest");

        assert!(cache.load(&changed, [&id], |_, _, _| {}).is_err());
    }

    #[test]
    fn dpt_validation_accepts_semantic_subtypes_with_the_same_wire_type() {
        assert!(check_dpt("1.001", Some("DPT-1 DPST-1-11"), ComObjectType::Uint1).is_ok());
        assert!(check_dpt("1", Some("DPST-1-11"), ComObjectType::Uint1).is_ok());
        assert!(matches!(check_dpt("1", None, ComObjectType::Byte1), Err(DptConflict::Unusable(_))));

        // A scene number for a scene control: the octet arrives, whatever the
        // device makes of it.
        let other_meaning =
            check_dpt("17.001", Some("DPST-18-1"), ComObjectType::Byte1).expect_err("main types differ");
        assert!(matches!(other_meaning, DptConflict::Meaning(reason) if reason.contains("main type is incompatible")));

        for product in [None, Some("DPT-1"), Some("DPT-5")] {
            let width = check_dpt("1.001", product, ComObjectType::Byte1).expect_err("wire widths differ");
            assert!(matches!(width, DptConflict::Unusable(reason) if reason.contains("DPT needs 1 bits")));
        }
    }

    #[test]
    fn a_dpt_without_a_size_of_its_own_fits_any_object() {
        assert!(check_dpt("235.001", Some("DPST-235-1"), ComObjectType::Byte6).is_ok());

        // A text of any length, and the type of a manufacturer.
        assert!(check_dpt("28.001", Some("DPST-28-1"), ComObjectType::Byte10).is_ok());
        assert!(check_dpt("60001.001", Some("DPST-60001-1"), ComObjectType::Byte3).is_ok());
        let other_type = check_dpt("60001.001", Some("DPST-60002-1"), ComObjectType::Byte3);
        assert!(matches!(other_type, Err(DptConflict::Unusable(_))), "its size is not known");
    }

    /// Line 1.1 with a sub-segment behind `coupler` and one device on it.
    fn sub_segment() -> AuthoredProject {
        let device = |keyword: &str, id: &str, address: &str| {
            format!(
                "{keyword} {id} {{ product package:\"sha256:{zero}\" catalog_item \"switch\" address {address} }}\n",
                zero = "0".repeat(64)
            )
        };
        let source = format!(
            "area 1 house {{ line 1 ground {{ medium tp1 {} segment 1 garden {{ medium tp1 {} {} }} }} }}\n",
            device("device", "switch", "1.1.10"),
            device("coupler", "coupler", "1.1.200"),
            device("device", "light", "1.1.201"),
        );

        AuthoredProject::parse(source).expect("topology parses")
    }

    #[test]
    fn a_device_declares_no_more_additional_addresses_than_its_product_has_slots() {
        let project = AuthoredProject::parse(
            r#"area 1 floor {
    line 0 main {
        medium tp1
        device router {
            product package:"sha256:0000000000000000000000000000000000000000000000000000000000000000" catalog_item "router"
            address 1.0.0
            routing filter
            ip_assignment dhcp
            multicast_ttl 16
            friendly_name "Line router"
            additional_address 1.0.2
            additional_address 1.0.3
        }
    }
}"#,
        )
        .expect("the project parses");

        // The System 7 program under a router's mask, so that it has a
        // KNX/IP side, with `capacity` additional-address slots.
        let product = |capacity: u32| {
            let xml = zweidraehte_ets_files::product::fixtures::SYSTEM7_MTXML
                .replace(r#"MaskVersion="MV-0705""#, r#"MaskVersion="MV-091A""#)
                .replace(
                    "<ApplicationProgram ",
                    &format!(r#"<ApplicationProgram AdditionalAddressesCount="{capacity}" "#),
                );

            ProductData::from_mtxml_str(&xml).expect("the fixture parses")
        };
        let configuration = |capacity| {
            PlacedDevice::new(&project, &project.devices["router"]).topology_configuration(&product(capacity), false)
        };

        let configured = configuration(2).expect("two addresses fit two slots");

        assert_eq!(configured.ip.expect("the tool configures the router").additional_individual_addresses.len(), 2);

        let refused = configuration(1).expect_err("two addresses do not fit one slot").to_string();

        assert!(refused.contains("declares 2 additional addresses, but its product holds 1"), "{refused}");
    }

    #[test]
    fn a_sub_segments_coupler_passes_its_devices_only_where_its_product_can_be_a_segment_coupler() {
        let project = sub_segment();
        let device = |id: &str| &project.devices[&ProjectDeviceId::new(id).expect("literal is an identifier")];
        let configuration = |id: &str, capabilities: &[CouplerCapability]| {
            let device = device(id);
            let segment = project.segment_around(device).expect("the device's segment is declared");

            PlacedDevice::new(&project, device).segment_coupler_configuration(&segment, capabilities)
        };

        let capable = [CouplerCapability::SecurityProxy, CouplerCapability::SegmentCoupler];

        // The coupler passes itself and the device behind it.
        let passed = configuration("coupler", &capable).expect("a capable coupler").expect("the segment's coupler");

        assert_eq!(passed.addresses, [200, 201].into());

        // A product that names no such capability cannot be loaded as one,
        // whatever else it can do.
        for capabilities in [&[][..], &[CouplerCapability::SecurityProxy]] {
            let refused = configuration("coupler", capabilities).expect_err("no segment coupler");
            assert!(refused.to_string().contains("cannot be a segment coupler"), "{refused}");
        }

        // Devices that are no sub-segment's coupler are none, capable or not.
        assert_eq!(configuration("light", &capable).expect("a device behind the coupler"), None);
        assert_eq!(configuration("switch", &[]).expect("a device of the line"), None);
    }
}
