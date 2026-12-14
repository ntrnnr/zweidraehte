//! Configuration-download conformance runner.
//!
//! The third runner besides `conformance-runner` (hand-written suites)
//! and `conformance-eitt` (vendor XML templates): where those two
//! drive the DUT with scripted telegrams, this one runs the **real
//! `zweidraehte-client` library** — `KnxBus`, `DeviceConnection`, the
//! load task over its bus device management — against the System 7 and System B DUTs through
//! the [`client_bridge`]. The scenarios are the end-to-end tier for
//! the ETS-style configuration download (roadmap items 4 + 5):
//! from-zero addressing, full download, re-download, unload, error
//! paths — each family driving its own load-control path.
//!
//! Preferred workspace command:
//!   cargo xtask conformance configuration [filter...]
//!
//! Direct runner invocation, after building every conformance binary:
//!   cargo run -p zweidraehte-conformance --bin conformance-configuration [filter...]
//!
//! Arguments:
//!   --list      Print every scenario name, by group, and run nothing.
//!   filter      Optional case-insensitive substring filters on
//!               scenario names. A filter that matches no scenario is an
//!               error, so a typo cannot pass as an empty, green run.
//!
//! Environment:
//!   RUST_LOG    Log level (error, warn, info, debug, trace)
//!   LIVE_LOGS   Print logs in real time instead of buffering
//!
//! The DUT always runs with spec-true timeouts (`KNX_TIME_DIVISOR=1`):
//! the client library on the other side uses real spec timers, so a
//! time-scaled DUT would disconnect mid-procedure.

use std::env;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use zweidraehte_client::{AddressTarget, MemorySpace, PropertyAddress, Protection, WriteCheck};

use log::LevelFilter;

use zweidraehte_client::{
    BusDeviceManagement, BusNetworkConfiguration, ConnectorInfo, DeviceConnection, GroupAddress, GroupService,
    GroupValueEncoding, IndividualAddress, InterfaceObjectType, KnxBus, SecurityEntry,
};
use zweidraehte_commissioning::PlannedProjectDevice;
use zweidraehte_commissioning::{
    BatchSelection, ProgrammingPolicy, ProjectBatchReport, ProjectInputRequest, ProjectMasterData,
    ProjectOperationInputs, ProjectPlanner, ProjectProduct, ProjectStatusCache, ProjectStatusRequest, ProjectTask,
};
use zweidraehte_conformance::dut::fixture_common::SECURE_FDSK;
use zweidraehte_conformance::dut::{
    bcu1_product, bcu1_stack, bcu2_light_switch_product, bcu2_product, bcu2_stack, ip_light_switch_product,
    ip_light_switch_stack, micro_system7_product, micro_system7_stack, rf_light_switch_product, rf_light_switch_stack,
    system_b_product, system7_product, system7_stack, systemb_stack,
};
use zweidraehte_conformance::harness::client_bridge::{self, BridgeMedium, DutControl};
use zweidraehte_conformance::harness::{ChildLifecycle, DutMode};
use zweidraehte_conformance::logger;
use zweidraehte_download::access::{
    AccessResult, ConnectionFacts, CouplerAccess, Credential, DeviceManagement, InterfaceControl,
    MemorySpace as AccessMemorySpace, ObjectSelector, PropertyDescription, RfFrames,
};
use zweidraehte_download::provider::{
    Device, EncodedConfiguration, EncodedParameter, GroupObjectProtection, GroupObjectSecurity,
    InstallationConfiguration, ObjectMembership, ResolvedKeyMaterial, SecurityConfig as DownloadSecurityConfig,
};
use zweidraehte_download::{
    AddressSpace, BuildInput, DeviceLink, DeviceProgrammingState, DownloadOptions, Load, LoadCallbacks, OnlineFacts,
    TaskRequest, Unload,
};
use zweidraehte_ets_files::MasterData;
use zweidraehte_ets_files::keyring::{Keyring, KeyringDevice, KeyringInterface, KeyringInterfaceType};
use zweidraehte_ets_files::product::{ApplicationProgramRelation, ManufacturerContent, ProductData, SelectedProduct};
use zweidraehte_ets_files::runtime::parse_application_program;
use zweidraehte_ets_files::schema::HardwareKnx;
use zweidraehte_knxprod::KnxprodOutput;
use zweidraehte_microdevice::frame::{EXTENDED_APDU, SYSTEM7_APDU};
use zweidraehte_project::{
    AuthoredProject, DeviceProgrammingRecord, DeviceProgrammingStatus, KeyEncoding, KeyEpoch, KeyId, KeyKind,
    KeyMaterialSource, KeyMetadata, KeyOrigin, KeyRecord, KeyScope, KeyState, KeyStoreError, ProductReference,
    ProjectDeviceId, ProjectStore, SecretBytes,
};
use zweidraehte_proto::messages::apdu::load_control::{
    AbsSegment, LoadControlRecord, LoadEvent, LoadState, LsmMachine, MemLoadControlRecord, RelSegment,
};
use zweidraehte_proto::pid;

// ============================================================================
// DUT constants (see conformance/src/dut/system7_stack.rs)
// ============================================================================

/// The DUT's snapshot identity (BDUT).
fn dut_ia() -> IndividualAddress {
    IndividualAddress::new(1, 0, 1)
}

/// The bus address this runner's client sends from (EDI, 10.15.254).
fn tester_ia() -> IndividualAddress {
    IndividualAddress::new(10, 15, 254)
}

// ============================================================================
// The load task against the DUT
// ============================================================================
//
// Every download and unload runs the library's load task
// (`zweidraehte_download::Load` / `Unload`) over the client's
// bus implementation of device management, exactly as a project batch
// does. The scenarios then check three kinds of evidence: the services the
// task sent (recorded below), the programming state it reports, and what
// the restarted DUT holds and does.

/// A configured DUT: the provider's normalized device and the Master Data
/// its mask is looked up in.
struct Configured {
    device: Device,
    master_data: Arc<MasterData>,
}

impl Configured {
    /// The device a project plan materialized.
    fn planned(planned: &PlannedProjectDevice) -> Result<Self, String> {
        let materialized = planned.device();
        let master_data = Arc::clone(
            materialized.product().master_data().ok_or_else(|| "the planned product has no Master Data".to_string())?,
        );
        let device =
            materialized.provider_device().map_err(|error| format!("normalizing the planned device: {error}"))?;

        Ok(Self { device, master_data })
    }

    /// Assemble a direct fixture device with the product's default object
    /// roster, against the product's own installation document.
    fn direct(
        product: &ProductData,
        installation: &InstallationConfiguration,
        parameters: Vec<EncodedParameter>,
        keys: ResolvedKeyMaterial,
    ) -> Result<Self, String> {
        let master_data = zweidraehte_ets_files::master_data::MasterDataLoadRequest::Product(product)
            .load()
            .map_err(|error| format!("loading versioned Master Data: {error}"))?;
        let product = product
            .clone()
            .bind_master_data(Arc::clone(&master_data))
            .map_err(|error| format!("associating Master Data: {error}"))?;
        let encoded = EncodedConfiguration {
            parameters,
            com_objects: product.com_objects().to_vec(),
            ..EncodedConfiguration::default()
        };
        let device = Device::new(&product, installation.clone(), &encoded, keys)
            .map_err(|error| format!("normalizing the fixture device: {error}"))?;

        Ok(Self { device, master_data })
    }

    /// The load-control path the profile of `mask` selects: memory where
    /// its Master Data declares `PropertyMappedLsms` zero, else properties.
    fn load_control_path(&self, mask: &str) -> Result<ExpectedLoadControlPath, String> {
        let profile = zweidraehte_download::build::device_profile(&self.master_data, mask, &self.device)
            .map_err(|error| format!("resolving the {mask} profile: {error}"))?;

        Ok(if profile.has_memory_mapped_load_controls() {
            ExpectedLoadControlPath::Memory
        } else {
            ExpectedLoadControlPath::Property
        })
    }

    /// The device's full application download, built offline for `mask`,
    /// with the association row width the device reported where its mask
    /// leaves it to the device.
    fn offline_build(
        &self,
        mask: &str,
        association_entry_size: Option<u8>,
    ) -> Result<zweidraehte_download::Build, String> {
        let profile = zweidraehte_download::build::device_profile(&self.master_data, mask, &self.device)
            .map_err(|error| format!("resolving the {mask} profile: {error}"))?;

        zweidraehte_download::build(&BuildInput {
            device: &self.device,
            profile: &profile,
            options: DownloadOptions::APPLICATION,
            access: zweidraehte_download::profile::DeviceAccess::Remote,
            online: &OnlineFacts { association_entry_size, ..Default::default() },
        })
        .map_err(|error| format!("building the {mask} download offline: {error}"))
    }
}

/// How the load task finds the DUT before giving it its address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    /// By the serial number the project knows.
    Serial([u8; 6]),
    /// By the programming button, which the scenario has pressed.
    ProgrammingButton,
    /// Already at its configured address; the address is not loaded.
    Configured,
}

/// One management service the load task asked of the DUT, as far as the
/// scenarios check it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Service {
    Connect,
    WriteMemory { address: u32, data: Vec<u8> },
    WriteProperty { object: ObjectSelector, pid: u16 },
    ControlProperty { object: ObjectSelector, pid: u16 },
    FunctionProperty { object: ObjectSelector, pid: u16 },
    Restart,
    MasterReset { erase_code: u8 },
}

/// Device management over the conformance bus that records the services
/// the load task sends.
struct Recording<'a> {
    inner: BusDeviceManagement<'a>,
    services: Vec<Service>,
    /// The mask (device descriptor type 0) of the last connection.
    mask: Option<u16>,
    /// Whether any connection was secured.
    secured: bool,
}

impl<'a> Recording<'a> {
    fn new(bus: &'a KnxBus, address: IndividualAddress) -> Self {
        Self {
            // The DUT sits on the tool's own line: no coupler is on the way.
            inner: BusDeviceManagement::new(bus, address),
            services: Vec::new(),
            mask: None,
            secured: false,
        }
    }
}

impl DeviceManagement for Recording<'_> {
    async fn connect(&mut self, connectionless: bool, credential: &Credential) -> AccessResult<ConnectionFacts> {
        self.services.push(Service::Connect);
        let facts = self.inner.connect(connectionless, credential).await?;
        self.mask = Some(facts.descriptor);
        self.secured |= credential.is_secure();

        Ok(facts)
    }

    async fn disconnect(&mut self) -> AccessResult<()> {
        self.inner.disconnect().await
    }

    fn is_connected(&self) -> bool {
        self.inner.is_connected()
    }

    // What a task says of how the DUT is talked to is the bus access's to
    // honour, since it is the one that splits a transfer into services and
    // frames. Every such call is passed on, the ones the trait has a
    // default for included: a default here would leave the access as it
    // was, and nothing would say so.

    // A task narrows the connection to what the way to the DUT passes, and
    // asks how much of a frame the security envelope takes.
    fn limit_apdu(&mut self, max_apdu: u16) -> u16 {
        self.inner.limit_apdu(max_apdu)
    }

    fn envelope(&self) -> u16 {
        self.inner.envelope()
    }

    // A connection that fell back to shorter frames says so here.
    fn carried_apdu(&self) -> Option<u16> {
        self.inner.carried_apdu()
    }

    // A DUT on a mask without long memory services is served 12 octets at
    // a time, however long a frame its connection carries.
    fn limit_memory_services(&mut self, octets: Option<u16>) {
        self.inner.limit_memory_services(octets);
    }

    async fn accept_unacknowledged_frames(&mut self) {
        self.inner.accept_unacknowledged_frames().await;
    }

    // The access of `Recording::new` has no direct connection to switch
    // to and stays on the bus; asking it keeps that its answer.
    async fn switch_to_direct(&mut self, serial: [u8; 6], credential: &Credential) -> bool {
        self.inner.switch_to_direct(serial, credential).await
    }

    async fn synchronize(&mut self) -> AccessResult<()> {
        self.inner.synchronize().await
    }

    async fn read_memory(
        &mut self,
        space: AccessMemorySpace,
        address: u32,
        count: u32,
        extended: bool,
    ) -> AccessResult<Vec<u8>> {
        self.inner.read_memory(space, address, count, extended).await
    }

    async fn write_memory(
        &mut self,
        space: AccessMemorySpace,
        address: u32,
        data: &[u8],
        verify: bool,
        extended: bool,
    ) -> AccessResult<()> {
        self.services.push(Service::WriteMemory { address, data: data.to_vec() });
        self.inner.write_memory(space, address, data, verify, extended).await
    }

    async fn read_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        start: u16,
        count: u16,
        element_size: u16,
    ) -> AccessResult<Vec<u8>> {
        self.inner.read_property(object, pid, start, count, element_size).await
    }

    async fn write_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        start: u16,
        count: u16,
        data: &[u8],
        verify: bool,
    ) -> AccessResult<()> {
        self.services.push(Service::WriteProperty { object, pid });
        self.inner.write_property(object, pid, start, count, data, verify).await
    }

    async fn describe_property(&mut self, object: ObjectSelector, pid: u16) -> AccessResult<PropertyDescription> {
        self.inner.describe_property(object, pid).await
    }

    async fn control_property(&mut self, object: ObjectSelector, pid: u16, data: &[u8]) -> AccessResult<u8> {
        self.services.push(Service::ControlProperty { object, pid });
        self.inner.control_property(object, pid, data).await
    }

    async fn function_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        data: &[u8],
        read: bool,
    ) -> AccessResult<Vec<u8>> {
        if !read {
            self.services.push(Service::FunctionProperty { object, pid });
        }

        self.inner.function_property(object, pid, data, read).await
    }

    async fn keep_fast_reception(&mut self, seconds: u8, credential: &Credential) -> AccessResult<()> {
        self.inner.keep_fast_reception(seconds, credential).await
    }

    async fn restart(&mut self) -> AccessResult<()> {
        self.services.push(Service::Restart);
        self.inner.restart().await
    }

    async fn master_reset(&mut self, erase_code: u8, channel: u8) -> AccessResult<u16> {
        self.services.push(Service::MasterReset { erase_code });
        self.inner.master_reset(erase_code, channel).await
    }

    async fn authorize(&mut self, key: u32) -> AccessResult<u8> {
        self.inner.authorize(key).await
    }

    async fn write_tool_key(&mut self, key: [u8; 16]) -> AccessResult<()> {
        self.inner.write_tool_key(key).await
    }

    async fn write_key(&mut self, level: u8, key: u32) -> AccessResult<u8> {
        self.inner.write_key(level, key).await
    }

    async fn read_adc(&mut self, channel: u8, count: u8) -> AccessResult<u16> {
        self.inner.read_adc(channel, count).await
    }

    async fn delay(&mut self, milliseconds: u32) {
        self.inner.delay(milliseconds).await;
    }
}

// The interface is the bus access's to describe. A wrapper that says
// nothing of it answers with the trait's defaults: the longest frames,
// from an address nobody knows, through no RF Multi interface. A task then
// neither refuses to give a device the interface's own address nor keeps
// that address among the ones it takes from a KNXnet/IP device.
impl InterfaceControl for Recording<'_> {
    fn interface_apdu(&self) -> u16 {
        self.inner.interface_apdu()
    }

    fn interface_address(&self) -> Option<IndividualAddress> {
        self.inner.interface_address()
    }

    fn rf_multi_interface(&self) -> bool {
        self.inner.rf_multi_interface()
    }

    async fn set_interface_frames(&mut self, frames: RfFrames) -> AccessResult<()> {
        self.inner.set_interface_frames(frames).await
    }
}

// No scenario puts a coupler on the way to its DUT, so none of these is
// asked. They are passed on all the same: what the bus access answers for
// a coupler is not the wrapper's to replace.
impl CouplerAccess for Recording<'_> {
    async fn set_rf_coupler_frames(
        &mut self,
        coupler: IndividualAddress,
        unicast: Option<RfFrames>,
        broadcast: Option<RfFrames>,
    ) -> AccessResult<()> {
        self.inner.set_rf_coupler_frames(coupler, unicast, broadcast).await
    }

    async fn connect_coupler(&mut self, coupler: IndividualAddress) -> AccessResult<ConnectionFacts> {
        self.inner.connect_coupler(coupler).await
    }

    async fn read_coupler_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        start: u16,
        count: u16,
        element_size: u16,
    ) -> AccessResult<Vec<u8>> {
        self.inner.read_coupler_property(object, pid, start, count, element_size).await
    }

    async fn describe_coupler_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
    ) -> AccessResult<PropertyDescription> {
        self.inner.describe_coupler_property(object, pid).await
    }

    async fn disconnect_coupler(&mut self) -> AccessResult<()> {
        self.inner.disconnect_coupler().await
    }
}

/// The decisions a scenario makes: none is expected, so a full download in
/// place of a partial one is allowed but noted, and every other decision
/// declines.
#[derive(Default)]
struct Decisions {
    full_download_confirmed: bool,
}

impl LoadCallbacks for Decisions {
    async fn access_key(&mut self, _level: u8) -> Option<u32> {
        None
    }

    async fn confirm_full_download(&mut self) -> bool {
        self.full_download_confirmed = true;
        true
    }

    async fn confirm_replacement(
        &mut self,
        _previous: [u8; 6],
        _current: [u8; 6],
    ) -> zweidraehte_download::Replacement {
        zweidraehte_download::Replacement::Declined
    }

    async fn confirm_unexpected_key(&mut self) -> bool {
        false
    }

    async fn unload_conflicting_device(&mut self, _address: IndividualAddress) -> bool {
        false
    }
}

/// What one load or unload did.
struct Run {
    services: Vec<Service>,
    /// What the task says the device holds afterwards.
    state: DeviceProgrammingState,
    /// The mask the DUT reported.
    mask: Option<u16>,
    /// Whether the task managed the DUT over a secured connection.
    secured: bool,
    /// Whether a partial download fell back to a full one.
    full_download_confirmed: bool,
}

/// Load `options` into the DUT, found as `target`, from `state`.
async fn load(
    bus: &KnxBus,
    configured: &Configured,
    options: DownloadOptions,
    target: Target,
    mut state: DeviceProgrammingState,
    context: &str,
) -> Result<Run, String> {
    let options = match target {
        Target::Serial(serial) => {
            state.serial_number = Some(serial);
            options | DownloadOptions::INDIVIDUAL_ADDRESS | DownloadOptions::SERIAL_NUMBER_AND_ADDRESS_VALID
        }
        Target::ProgrammingButton => options | DownloadOptions::INDIVIDUAL_ADDRESS,
        Target::Configured => options,
    };

    let mut device = Recording::new(bus, configured.device.individual_address);
    let mut decisions = Decisions::default();

    // The runner's interface stands on the DUT's own segment, in its
    // domain. A device on an IP line has no domain address of its own:
    // the IP configuration the tool manages says it is on one.
    let local = zweidraehte_download::path::Domain::new(
        match configured.device.topology.domain_address {
            Some(zweidraehte_project::DomainAddress::Pl(_)) => zweidraehte_project::Medium::Pl110,
            Some(zweidraehte_project::DomainAddress::Rf(_)) => zweidraehte_project::Medium::Rf,
            Some(zweidraehte_project::DomainAddress::Ip(_)) => zweidraehte_project::Medium::Ip,
            None if configured.device.topology.ip.is_some() => zweidraehte_project::Medium::Ip,
            None => zweidraehte_project::Medium::Tp1,
        },
        configured.device.topology.domain_address,
    );
    let path = zweidraehte_download::path::CommunicationPath::direct();
    let request = TaskRequest::new(&configured.device, &configured.master_data, &path).with_interface(local);

    let mut network = BusNetworkConfiguration::new(bus);
    let outcome =
        DeviceLink::new(&mut device, request).perform(Load::new(options, &mut network, &mut decisions), state).await;
    let Recording { inner, services, mask, secured, .. } = device;
    let _ = inner.close().await;
    outcome.result.map_err(|error| format!("{context}: load: {error}"))?;

    // A completed load reports every part it loaded as loaded.
    let state = outcome.state;

    // The load secures its own connections and leaves the bus keyring as
    // it found it. The scenarios inspect the DUT over keyring connections
    // afterwards, so the runner registers the key the load reports the
    // device to hold. A load that reports none leaves the keyring alone.
    if let (Some(key), Some(serial)) = (state.loaded_key.key(), state.serial_number) {
        bus.set_device_security(
            configured.device.individual_address,
            SecurityEntry::secure_with_tool_key(*key, serial),
        )
        .await
        .map_err(|error| format!("{context}: registering the loaded tool key: {error}"))?;
    }

    if options.contains(DownloadOptions::INDIVIDUAL_ADDRESS) && !state.individual_address_loaded {
        return Err(format!("{context}: the address is not reported loaded"));
    }

    if options.contains(DownloadOptions::FULL_APPLICATION)
        && !(state.application_program_loaded && state.parameters_loaded && state.communication_part_loaded)
    {
        return Err(format!("{context}: a full download left parts unloaded: {state:?}"));
    }

    if options.contains(DownloadOptions::GROUP_COMMUNICATION) && !state.communication_part_loaded {
        return Err(format!("{context}: group communication is not reported loaded"));
    }

    Ok(Run { services, state, mask, secured, full_download_confirmed: decisions.full_download_confirmed })
}

/// Unload `options` from the DUT at its configured address; the task
/// starts from a device that holds everything.
async fn unload(bus: &KnxBus, configured: &Configured, options: DownloadOptions, context: &str) -> Result<Run, String> {
    let state = DeviceProgrammingState {
        individual_address_loaded: true,
        medium_config_loaded: true,
        application_program_loaded: true,
        parameters_loaded: true,
        communication_part_loaded: true,
        ..Default::default()
    };
    let mut device = Recording::new(bus, configured.device.individual_address);
    let mut decisions = Decisions::default();

    // The conformance device is on the interface's own line; its medium
    // is never RF here, so the request names no interface.
    let path = zweidraehte_download::path::CommunicationPath::direct();
    let request = TaskRequest::new(&configured.device, &configured.master_data, &path);

    let mut network = BusNetworkConfiguration::new(bus);
    let outcome =
        DeviceLink::new(&mut device, request).perform(Unload::new(options, &mut network, &mut decisions), state).await;
    let Recording { inner, services, mask, secured, .. } = device;
    let _ = inner.close().await;
    outcome.result.map_err(|error| format!("{context}: unload: {error}"))?;

    let state = outcome.state;
    if state.application_program_loaded || state.parameters_loaded || state.communication_part_loaded {
        return Err(format!("{context}: the unload left application parts loaded: {state:?}"));
    }

    Ok(Run { services, state, mask, secured, full_download_confirmed: decisions.full_download_confirmed })
}

impl Run {
    fn require_mask(&self, expected: u16, context: &str) -> Result<(), String> {
        match self.mask {
            Some(mask) if mask == expected => Ok(()),
            other => Err(format!("{context}: the DUT reported mask {other:04X?}, expected {expected:04X}")),
        }
    }
}

// ============================================================================
// Entry point
// ============================================================================

#[tokio::main]
async fn main() -> ExitCode {
    // Anything that looks like an option and is not `--list` is refused
    // rather than taken as a filter, which would then match nothing.
    let mut list = false;
    let mut filters: Vec<String> = Vec::new();
    for argument in env::args().skip(1) {
        match argument.as_str() {
            "--list" => list = true,
            option if option.starts_with('-') => {
                eprintln!("unknown option {option}; the runner takes --list and scenario name filters");

                return ExitCode::FAILURE;
            }
            filter => filters.push(filter.to_lowercase()),
        }
    }

    let log_level = match env::var("RUST_LOG").ok().as_deref() {
        Some("error") => LevelFilter::Error,
        Some("warn") => LevelFilter::Warn,
        Some("info") => LevelFilter::Info,
        Some("debug") => LevelFilter::Debug,
        Some("trace") => LevelFilter::Trace,
        _ => LevelFilter::Info,
    };
    let live_logs = env::var("LIVE_LOGS").is_ok();
    logger::init(log_level, live_logs);

    // Spec-true DUT timers; see the module docs.
    // SAFETY: single-threaded at this point, before the child spawns.
    unsafe { env::set_var("KNX_TIME_DIVISOR", "1") };

    println!("╔═════════════════════════════════════════════════════════════╗");
    println!("║           KNX Configuration Download Test Runner            ║");
    println!("╚═════════════════════════════════════════════════════════════╝\n");

    // ------------------------------------------------------------------
    // Scenarios are grouped by device family: each group brings up its
    // own DUT and its own bus, because the two families are different
    // devices with different masks. Each scenario starts from a
    // factory-fresh DUT (full reset) and must close every connection
    // it opens — a leaked TL connection would wedge the
    // single-connection client.
    // ------------------------------------------------------------------
    type ScenarioGroup = (&'static str, DutMode, &'static [(&'static str, Scenario)]);

    let groups: &[ScenarioGroup] = &[
        ("BCU1 (mask 0012)", DutMode::Bcu1, &[(
            "BCU1 programming-button download through the load task",
            scenario_bcu1_programmer_download,
        )]),
        ("System 7 (mask 0705)", DutMode::System7, &[
            ("device descriptor smoke read", scenario_system7_descriptor),
            ("programming-mode individual addressing", scenario_system7_programming_mode_addressing),
            ("full download rewires the device", scenario_system7_full_download),
            ("unload-all declares the tables invalid", scenario_system7_unload_all),
            ("oversized segment allocation enters Error", scenario_system7_oversized_segment),
        ]),
        ("System 7 (mask 0705, Data Secure capable)", DutMode::System7Secure, &[(
            "secure System 7 commissioning through the load task",
            scenario_system7_secure_programmer,
        )]),
        ("BCU2 (mask 0020)", DutMode::Bcu2, &[
            ("BCU2 descriptor smoke read", scenario_bcu2_descriptor),
            ("BCU2 mandatory configuration properties", scenario_bcu2_required_properties),
            ("BCU2 programming-mode individual addressing", scenario_bcu2_programming_mode_addressing),
            ("BCU2 download over the property path", scenario_bcu2_full_download),
            ("BCU2 light-switch product download with parameters", scenario_bcu2_light_switch_download),
            ("BCU2 unload-all invalidates the tables", scenario_bcu2_unload_all),
        ]),
        ("BCU2 (mask 0021, Data Secure capable)", DutMode::Bcu2Secure, &[
            ("BCU2 0021 descriptor smoke read", scenario_bcu2_0021_descriptor),
            ("BCU2 0021 programming-mode individual addressing", scenario_bcu2_programming_mode_addressing),
            ("BCU2 0021 plain download over the property path", scenario_bcu2_0021_full_download),
            ("BCU2 0021 plain light-switch download with parameters", scenario_bcu2_0021_light_switch_download),
            ("BCU2 0021 unload-all invalidates the tables", scenario_bcu2_0021_unload_all),
            ("BCU2 0021 low-level secure table and group regression", scenario_bcu2_secure_commission),
        ]),
        ("BCU2 (mask 0021, load-task isolation)", DutMode::Bcu2Secure, &[(
            "BCU2 0021 secure commissioning through the load task",
            scenario_bcu2_secure_programmer,
        )]),
        ("Micro System 7 (mask 0705, micro stack)", DutMode::MicroSystem7, &[
            ("micro-S7 descriptor smoke read", scenario_micro_s7_descriptor::<SYSTEM7_APDU>),
            ("micro-S7 programming-mode individual addressing", scenario_micro_s7_programming_mode_addressing),
            ("micro-S7 download over the profile's load-control path", scenario_micro_s7_full_download::<SYSTEM7_APDU>),
            ("micro-S7 unload-all over the profile's load-control path", scenario_micro_s7_unload_all),
            ("micro-S7 oversized segment allocation enters Error", scenario_micro_s7_oversized_segment),
        ]),
        ("Micro System 7 (mask 0705, Data Secure capable)", DutMode::MicroSystem7Secure, &[
            ("micro-S7 secure composition descriptor in plain mode", scenario_micro_s7_secure_plain_descriptor),
            (
                "micro-S7 secure composition individual addressing in plain mode",
                scenario_micro_s7_secure_plain_addressing,
            ),
            ("micro-S7 secure composition plain download", scenario_micro_s7_secure_plain_download),
            ("micro-S7 secure composition plain unload", scenario_micro_s7_secure_plain_unload),
            ("micro-S7 secure composition oversized allocation enters Error", scenario_micro_s7_secure_plain_oversized),
            ("micro-S7 low-level secure persistence and group regression", scenario_micro_s7_secure_commission),
        ]),
        ("Micro System 7 (load-task isolation)", DutMode::MicroSystem7Secure, &[(
            "micro-S7 secure commissioning through the load task",
            scenario_micro_s7_secure_programmer,
        )]),
        ("System B (mask 07B0)", DutMode::SystemB, &[
            ("system B descriptor smoke read", scenario_system_b_descriptor),
            ("system B download over the property path", scenario_system_b_full_download),
            ("system B application unload over the load state machines", scenario_system_b_unload_all),
            ("system B oversized relative allocation enters Error", scenario_system_b_oversized_segment),
            ("system B re-download without factory reset", scenario_system_b_redownload),
            ("system B partial group downloads from known and unknown state", scenario_system_b_scoped_downloads),
            ("system B project batch: update, current device, complete unload", scenario_system_b_project_batch),
        ]),
        ("System B (mask 07B0, Data Secure capable)", DutMode::SystemBSecure, &[
            ("secure System B commissioning through the load task", scenario_system_b_secure_programmer),
            // Runs after a scenario whose telegrams the runner bus has seen:
            // commissioning must raise the device's sending sequence number
            // above them.
            ("secure System B commissioning through a project batch", scenario_system_b_secure_project_batch),
        ]),
        ("System B RF (mask 27B0)", DutMode::SystemBRf, &[(
            "RF network load writes the domain before the address",
            scenario_rf_network_load,
        )]),
        ("System B RF (mask 27B0, Data Secure capable)", DutMode::SystemBRfSecure, &[(
            "secure RF network load writes the domain under the FDSK",
            scenario_rf_secure_network_load,
        )]),
        ("System B KNX/IP (mask 57B0, Data Secure capable)", DutMode::SystemBIpDataSecure, &[(
            "secure KNX/IP network load writes the routing multicast address under the FDSK",
            scenario_ip_secure_network_load,
        )]),
    ];

    let matches = |name: &str| filters.is_empty() || filters.iter().any(|f| name.to_lowercase().contains(f));

    if list {
        for (group_name, _, scenarios) in groups {
            println!("── {group_name}");
            for (name, _) in *scenarios {
                println!("   {name}");
            }
        }

        return ExitCode::SUCCESS;
    }

    // Every filter must select something. Without this check a misspelt
    // filter ran nothing, or less than intended, and still reported
    // success.
    let unmatched: Vec<&String> = filters
        .iter()
        .filter(|filter| {
            !groups
                .iter()
                .flat_map(|(_, _, scenarios)| scenarios.iter())
                .any(|(name, _)| name.to_lowercase().contains(*filter))
        })
        .collect();
    if !unmatched.is_empty() {
        eprintln!("no scenario matches {unmatched:?}; run with --list to see the scenario names");

        return ExitCode::FAILURE;
    }

    let mut passed = 0usize;
    let mut failed = 0usize;

    for (group_name, dut_mode, scenarios) in groups {
        let selected: Vec<_> = scenarios.iter().filter(|(name, _)| matches(name)).collect();

        if selected.is_empty() {
            continue;
        }

        println!("── {group_name}");

        let mut lifecycle = match ChildLifecycle::new(*dut_mode) {
            Ok(lifecycle) => lifecycle,
            Err(e) => {
                eprintln!("failed to set up the {group_name} DUT lifecycle: {e}");

                return ExitCode::FAILURE;
            }
        };
        if let Err(e) = lifecycle.spawn_and_wait_roi().await {
            eprintln!("failed to spawn the {group_name} DUT: {e}");

            return ExitCode::FAILURE;
        }

        // An RF or KNX/IP DUT is reached through an interface on the
        // project's domain, which the factory-fresh DUT is not in.
        let medium = match dut_mode {
            DutMode::SystemBRf | DutMode::SystemBRfSecure => {
                BridgeMedium::Rf { domain: RF_PROJECT_DOMAIN, serial: RF_INTERFACE_SERIAL }
            }
            DutMode::SystemBIpDataSecure => {
                BridgeMedium::Ip { multicast: IP_PROJECT_MULTICAST, address: IP_ROUTER_ADDRESS }
            }
            _ => BridgeMedium::Tp1,
        };

        let (connector, control) = client_bridge::spawn_on(lifecycle, medium);
        let bus = KnxBus::builder().attach(connector, ConnectorInfo::new(tester_ia(), 254));

        for (name, scenario) in selected {
            print!("• {name} ... ");
            logger::start_test(name);

            if let Err(e) = control.full_reset().await {
                println!("FAIL (DUT reset: {e})");
                logger::end_test();
                failed += 1;

                continue;
            }

            match scenario(&bus, &control).await {
                Ok(()) => {
                    println!("PASS");
                    logger::end_test();
                    passed += 1;
                }
                Err(e) => {
                    println!("FAIL\n    {e}");
                    logger::print_logs(&logger::end_test(), "    ");
                    failed += 1;
                }
            }
        }

        let _ = bus.disconnect().await;
        println!();
    }

    println!("\n═══════════════════════════════════════════════════════════════");
    println!("  {passed} passed, {failed} failed");
    println!("═══════════════════════════════════════════════════════════════");
    if failed == 0 { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

type Scenario =
    for<'a> fn(&'a KnxBus, &'a DutControl) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>>;

/// Best-effort close that never masks the scenario's own error.
async fn close_quietly(conn: DeviceConnection) {
    let _ = conn.close().await;
}

/// The path the load task drove the load state machines over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpectedLoadControlPath {
    /// `PID_LOAD_STATE_CONTROL` of each table object.
    Property,
    /// The memory-mapped load control at 0104h.
    Memory,
}

/// The memory-mapped load-control address of System 7 masks.
const MEMORY_LOAD_CONTROL: u32 = 0x0104;

/// Check that the run drove its load state machines over `expected` and
/// only over it.
fn assert_load_control_path(run: &Run, expected: ExpectedLoadControlPath, context: &str) -> Result<(), String> {
    let property = run.services.iter().any(|service| {
        matches!(service,
            Service::ControlProperty { pid, .. } | Service::WriteProperty { pid, .. }
                if *pid == pid::LOAD_STATE_CONTROL)
    });
    let memory = run
        .services
        .iter()
        .any(|service| matches!(service, Service::WriteMemory { address, .. } if *address == MEMORY_LOAD_CONTROL));

    let observed = match (property, memory) {
        (true, false) => ExpectedLoadControlPath::Property,
        (false, true) => ExpectedLoadControlPath::Memory,
        (false, false) => return Err(format!("{context}: the task drove no load state machine")),
        (true, true) => return Err(format!("{context}: the task drove load state machines over both paths")),
    };
    if observed != expected {
        return Err(format!("{context}: expected {expected:?} load control, the task used {observed:?}"));
    }

    Ok(())
}

/// The BCU2 RunError byte, which halts the application while its image is
/// written.
const BCU2_RUN_ERROR: u32 = 0x010D;

/// Check that the BCU2 download halted the application through RunError
/// before writing image bytes into its live EEPROM, released it afterwards,
/// and restarted the device last.
fn assert_bcu2_run_error_window(run: &Run) -> Result<(), String> {
    let services = &run.services;
    let run_error = |value: u8| move |service: &Service| matches!(service, Service::WriteMemory { address, data } if *address == BCU2_RUN_ERROR && data == &[value]);
    let halt = services
        .iter()
        .position(run_error(0x00))
        .ok_or_else(|| "BCU2 download never halts the application through RunError".to_string())?;
    let resume = services
        .iter()
        .rposition(run_error(0xFF))
        .ok_or_else(|| "BCU2 download never releases RunError after writing the image".to_string())?;

    let restart = services
        .iter()
        .rposition(|service| *service == Service::Restart)
        .ok_or_else(|| "BCU2 download never restarts the loaded application".to_string())?;
    if !(halt < resume && resume < restart) {
        return Err(format!("BCU2 RunError window is out of order: halt {halt}, resume {resume}, restart {restart}"));
    }

    // Image bytes are the memory writes into the BCU2's EEPROM other than
    // RunError and the load control; they belong inside the window.
    let image_writes: Vec<_> = services
        .iter()
        .enumerate()
        .filter_map(|(index, service)| match service {
            Service::WriteMemory { address, .. }
                if (0x0100..0x0470).contains(address)
                    && *address != BCU2_RUN_ERROR
                    && *address != MEMORY_LOAD_CONTROL =>
            {
                Some(index)
            }
            _ => None,
        })
        .collect();

    if image_writes.is_empty() {
        return Err("BCU2 download writes no image data".to_string());
    }

    if image_writes.iter().any(|index| *index <= halt || *index >= resume) {
        return Err(format!("BCU2 image writes {image_writes:?} escape the RunError window {halt}..{resume}"));
    }

    Ok(())
}

/// Check that a System B build places its tables relative to the load
/// state machines' allocations, never at absolute addresses.
fn assert_system_b_relative_image(build: &zweidraehte_download::Build) -> Result<(), String> {
    let segments = build.image.as_ref().map_or(&[][..], |image| image.segments());
    if segments.iter().any(|segment| segment.location().space() == AddressSpace::StandardMemory) {
        return Err("a System B image must carry no absolute standard-memory segments".to_string());
    }

    if !segments
        .iter()
        .any(|segment| segment.location().space() == AddressSpace::RelativeMemory && segment.location().object() == 1)
    {
        return Err("no address-table image content built for System B object 1".to_string());
    }

    Ok(())
}

fn decode_load_state(bytes: &[u8], context: &str) -> Result<LoadState, String> {
    let value = bytes.first().copied().ok_or_else(|| format!("{context}: empty load-state response"))?;

    LoadState::try_from(value).map_err(|_| format!("{context}: unknown load-state value {value:#04X}"))
}

async fn memory_load_state(
    connection: &mut DeviceConnection,
    machine: LsmMachine,
    context: &str,
) -> Result<LoadState, String> {
    const LOAD_STATUS_BASE: u16 = 0xB6EA;

    let offset = u16::from(machine as u8) - 1;
    let bytes = connection
        .memory_read(MemorySpace::Standard, u32::from(LOAD_STATUS_BASE + offset), 1)
        .await
        .map_err(|error| format!("{context}: reading memory load state: {error}"))?;

    decode_load_state(&bytes, context)
}

async fn property_load_state(
    connection: &mut DeviceConnection,
    object: u8,
    context: &str,
) -> Result<LoadState, String> {
    let bytes = connection
        .property_read(PropertyAddress::indexed(object, pid::LOAD_STATE_CONTROL).expect("PID fits one octet"), 1, 1)
        .await
        .map_err(|error| format!("{context}: reading property load state: {error}"))?;

    decode_load_state(&bytes, context)
}

/// Read and validate the micro-System-7 fixture's product-owned wide-pointer
/// communication-object table.
///
/// A standard-frame `A_Memory_Read` response carries at most 12 data octets
/// at this target's 15-octet APDU limit. The physical table is 51 octets, so
/// verification must use the same bounded chunking as a management client;
/// asking for the whole table produces a regular negative response.
async fn assert_micro_system7_cot(connection: &mut DeviceConnection, context: &str) -> Result<(), String> {
    const MAX_MEMORY_DATA: usize = 12;
    const COT_ADDRESS: u16 = 0x4200;

    let expected_cot = micro_system7_stack::COM_OBJECTS;
    let cot_len = 3 + expected_cot.len() * 4;
    let mut cot = Vec::with_capacity(cot_len);

    for offset in (0..cot_len).step_by(MAX_MEMORY_DATA) {
        let count = (cot_len - offset).min(MAX_MEMORY_DATA);
        let address = COT_ADDRESS
            .checked_add(u16::try_from(offset).map_err(|_| format!("{context}: COT offset exceeds u16"))?)
            .ok_or_else(|| format!("{context}: COT read address overflow"))?;

        let chunk = connection
            .memory_read(
                MemorySpace::Standard,
                u32::from(address),
                u8::try_from(count).expect("COT chunk is at most 12 octets"),
            )
            .await
            .map_err(|error| format!("{context}: reading COT chunk at {address:04X}: {error}"))?;
        if chunk.len() != count {
            return Err(format!(
                "{context}: COT chunk at {address:04X} returned {} bytes, expected {count}",
                chunk.len()
            ));
        }

        cot.extend_from_slice(&chunk);
    }

    let expected_count = u8::try_from(expected_cot.len()).map_err(|_| format!("{context}: COT count exceeds u8"))?;
    if cot[0] != expected_count || cot[1..3] != [0x00, 0xD0] {
        return Err(format!(
            "{context}: COT header {:02X?}, expected count {expected_count} and RAM-flags pointer 00D0",
            &cot[..3]
        ));
    }

    for (asap, expected) in expected_cot.iter().enumerate() {
        let offset = 3 + asap * 4;

        let row = &cot[offset..offset + 4];
        if row[..2] != expected.data_ptr.to_be_bytes() {
            return Err(format!(
                "{context}: COT ASAP {asap} data pointer {:02X?}, expected {:04X}",
                &row[..2],
                expected.data_ptr
            ));
        }

        if (asap == 0 || asap >= 8) && row[2..] != [expected.config, expected.value_type] {
            return Err(format!(
                "{context}: COT undeclared ASAP {asap} config/type {:02X?}, expected {:02X?}",
                &row[2..],
                [expected.config, expected.value_type]
            ));
        }
    }

    Ok(())
}

async fn raw_memory_oversized_segment(
    connection: &mut DeviceConnection,
    segment: AbsSegment,
    context: &str,
) -> Result<(), String> {
    const LOAD_CONTROL_ADDRESS: u16 = 0x0104;
    const MACHINE: LsmMachine = LsmMachine::AddressTable;

    connection
        .memory_write(
            MemorySpace::Standard,
            u32::from(LOAD_CONTROL_ADDRESS),
            &MemLoadControlRecord::event(MACHINE, LoadEvent::StartLoading),
            WriteCheck::Acknowledged,
        )
        .await
        .map_err(|error| format!("{context}: starting memory load: {error}"))?;

    if memory_load_state(connection, MACHINE, context).await? != LoadState::Loading {
        return Err(format!("{context}: address table did not enter Loading"));
    }

    connection
        .memory_write(
            MemorySpace::Standard,
            u32::from(LOAD_CONTROL_ADDRESS),
            &MemLoadControlRecord::abs_segment(MACHINE, &segment),
            WriteCheck::Acknowledged,
        )
        .await
        .map_err(|error| format!("{context}: declaring oversized memory segment: {error}"))?;

    let rejected = memory_load_state(connection, MACHINE, context).await?;
    if rejected != LoadState::Err {
        return Err(format!("{context}: oversized segment left address table in {rejected:?}, expected Error"));
    }

    connection
        .memory_write(
            MemorySpace::Standard,
            u32::from(LOAD_CONTROL_ADDRESS),
            &MemLoadControlRecord::event(MACHINE, LoadEvent::Unload),
            WriteCheck::Acknowledged,
        )
        .await
        .map_err(|error| format!("{context}: recovering memory load state: {error}"))?;

    let recovered = memory_load_state(connection, MACHINE, context).await?;
    if recovered != LoadState::Unloaded {
        return Err(format!("{context}: recovery left address table in {recovered:?}, expected Unloaded"));
    }

    Ok(())
}

async fn raw_property_oversized_segment(
    connection: &mut DeviceConnection,
    segment: RelSegment,
    context: &str,
) -> Result<(), String> {
    const OBJECT: u8 = 1;

    connection
        .property_write(
            PropertyAddress::indexed(OBJECT, pid::LOAD_STATE_CONTROL).expect("PID fits one octet"),
            1,
            1,
            &LoadControlRecord::event(LoadEvent::StartLoading),
        )
        .await
        .map_err(|error| format!("{context}: starting property load: {error}"))?;

    if property_load_state(connection, OBJECT, context).await? != LoadState::Loading {
        return Err(format!("{context}: address table did not enter Loading"));
    }

    connection
        .property_write(
            PropertyAddress::indexed(OBJECT, pid::LOAD_STATE_CONTROL).expect("PID fits one octet"),
            1,
            1,
            &LoadControlRecord::rel_segment(&segment),
        )
        .await
        .map_err(|error| format!("{context}: declaring oversized relative segment: {error}"))?;

    let rejected = property_load_state(connection, OBJECT, context).await?;
    if rejected != LoadState::Err {
        return Err(format!("{context}: oversized segment left address table in {rejected:?}, expected Error"));
    }

    connection
        .property_write(
            PropertyAddress::indexed(OBJECT, pid::LOAD_STATE_CONTROL).expect("PID fits one octet"),
            1,
            1,
            &LoadControlRecord::event(LoadEvent::Unload),
        )
        .await
        .map_err(|error| format!("{context}: recovering property load state: {error}"))?;

    let recovered = property_load_state(connection, OBJECT, context).await?;
    if recovered != LoadState::Unloaded {
        return Err(format!("{context}: recovery left address table in {recovered:?}, expected Unloaded"));
    }

    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecureFixtureKeySources {
    Direct,
    KeyringOnly,
    MatchingProjectAndKeyring,
    RejectedConflictThenKeyring,
}

fn fixture_keyring(serial_number: [u8; 6], tool_key: [u8; 16], group_keys: &[(GroupAddress, [u8; 16])]) -> Keyring {
    let group_addresses =
        group_keys.iter().map(|(group, _)| (u16::from_be_bytes(group.0), vec![tester_ia()])).collect();
    let group_keys = group_keys.iter().map(|(group, key)| (u16::from_be_bytes(group.0), *key)).collect();

    Keyring::new("configuration conformance".to_string(), "zweidraehte".to_string(), "2026-08-24T00:00:00Z".to_string())
        .with_interfaces(vec![
            KeyringInterface::new(KeyringInterfaceType::Usb, tester_ia()).with_group_addresses(group_addresses),
        ])
        .with_group_keys(group_keys)
        .with_devices(vec![
            KeyringDevice::new(dut_ia())
                .with_tool_key(Some(tool_key))
                .with_fdsk(Some(SECURE_FDSK))
                .with_serial(Some(serial_number)),
        ])
}

#[derive(Default)]
struct FixtureKeySource {
    values: std::collections::BTreeMap<KeyId, [u8; 16]>,
}

impl FixtureKeySource {
    fn secure(tool_key: [u8; 16], group_keys: &[(&str, [u8; 16])]) -> Self {
        let mut values = [
            (KeyId { scope: KeyScope::Device("dut".into()), kind: KeyKind::Fdsk }, SECURE_FDSK),
            (KeyId { scope: KeyScope::Device("dut".into()), kind: KeyKind::ToolKey }, tool_key),
        ]
        .into_iter()
        .collect::<std::collections::BTreeMap<_, _>>();

        for (group, key) in group_keys {
            values.insert(KeyId { scope: KeyScope::Group((*group).into()), kind: KeyKind::GroupKey }, *key);
        }

        Self { values }
    }
}

impl KeyMaterialSource for FixtureKeySource {
    fn list(&self) -> Result<Vec<KeyMetadata>, KeyStoreError> {
        self.values.iter().map(|(id, value)| Ok(fixture_key_record(id.clone(), *value).metadata)).collect()
    }

    fn read(&self, id: &KeyId, _epoch: Option<KeyEpoch>) -> Result<Option<KeyRecord>, KeyStoreError> {
        Ok(self.values.get(id).map(|value| fixture_key_record(id.clone(), *value)))
    }
}

fn fixture_key_record(id: KeyId, value: [u8; 16]) -> KeyRecord {
    let value = SecretBytes::new(value);
    KeyRecord {
        metadata: KeyMetadata {
            id,
            epoch: None,
            origin: KeyOrigin::Manual,
            encoding: KeyEncoding::Binary,
            state: KeyState::Active,
            fingerprint: value.fingerprint(),
        },
        value,
        embedded_serial: None,
        password: None,
    }
}

// These helpers inject already-parsed `ProjectProduct` values and therefore
// never open the project package store. Still author the same durable selector
// shape as a real project so conformance coverage cannot preserve removed
// loose-MTXML syntax by accident.
const FIXTURE_PACKAGE_ID: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const FIXTURE_CATALOG_ITEM_ID: &str = "conformance-fixture";

/// Resolve the same Catalog/Product/Hardware2Program chain a project package
/// loader would retain. The generated fixtures are complete package content;
/// throwing away Hardware.xml would make AP2 presence unknowable and would no
/// longer exercise the production commissioning boundary.
fn generated_fixture_product(output: KnxprodOutput, context: &str) -> Result<SelectedProduct, String> {
    let content = ManufacturerContent::from(&output);
    let catalogue_products =
        content.catalogue_products().map_err(|error| format!("{context}: resolving generated catalogue: {error}"))?;

    let [catalogue_product] = catalogue_products.as_slice() else {
        return Err(format!(
            "{context}: generated catalogue resolves {} products, expected one",
            catalogue_products.len()
        ));
    };

    let mtxml = output
        .application_programs
        .iter()
        .find(|(id, _)| id == &catalogue_product.application_program_id)
        .map(|(_, xml)| xml.clone())
        .ok_or_else(|| {
            format!(
                "{context}: generated catalogue selects missing application {}",
                catalogue_product.application_program_id
            )
        })?;
    let document = parse_application_program(&mtxml)
        .map_err(|error| format!("{context}: parsing generated application: {error}"))?;
    let program = document
        .manufacturer_data
        .manufacturer
        .application_programs
        .programs
        .first()
        .ok_or_else(|| format!("{context}: generated application document is empty"))?;
    let hardware: HardwareKnx = quick_xml::de::from_str(output.hardware.trim_start_matches('\u{feff}'))
        .map_err(|error| format!("{context}: parsing generated Hardware.xml: {error}"))?;

    let pairing = hardware
        .resolve_application_program_pairing(&program.id, Some(&program.program_type))
        .map_err(|error| format!("{context}: validating generated hardware relation: {error}"))?
        .ok_or_else(|| format!("{context}: Hardware.xml has no relation for {}", program.id))?;
    if pairing.hardware_id != catalogue_product.hardware_id
        || pairing.hardware2program_id != catalogue_product.hardware2program_id
    {
        return Err(format!(
            "{context}: Catalog.xml selects {}/{}, but Hardware.xml resolves {}/{}",
            catalogue_product.hardware_id,
            catalogue_product.hardware2program_id,
            pairing.hardware_id,
            pairing.hardware2program_id
        ));
    }

    let relation = ApplicationProgramRelation {
        product_id: Some(catalogue_product.product_id.clone()),
        catalog_item_id: Some(catalogue_product.catalogue_item_id.clone()),
        hardware: pairing,
    };

    SelectedProduct::from_document(document, Some(relation), None)
        .map_err(|error| format!("{context}: extracting generated product: {error}"))
}

/// Loose fixtures deliberately have no package-owned hardware relationship.
fn loose_fixture_product(mtxml: &str) -> Result<SelectedProduct, String> {
    let document = parse_application_program(mtxml).map_err(|error| format!("parsing fixture MTXML: {error}"))?;
    SelectedProduct::from_document(document, None, None)
        .map_err(|error| format!("extracting fixture product with schema provenance: {error}"))
}

fn parse_fixture_project(source: impl Into<String>, context: &str) -> Result<AuthoredProject, String> {
    let authored = AuthoredProject::parse(source).map_err(|error| format!("parsing {context} project: {error}"))?;
    let product = &authored.devices.get("dut").ok_or_else(|| format!("{context} project has no `dut` device"))?.product;
    match product {
        ProductReference::Package { package, catalog_item }
            if package.to_string() == FIXTURE_PACKAGE_ID && catalog_item == FIXTURE_CATALOG_ITEM_ID => {}
        other => return Err(format!("{context} project parsed an unexpected product selector {other:?}")),
    }

    Ok(authored)
}

/// Plan the one-device plain project around `product` and return its
/// configured device.
#[allow(clippy::too_many_arguments)]
fn plain_project_fixture(
    product: SelectedProduct,
    desired_address: IndividualAddress,
    serial_number: Option<[u8; 6]>,
    group: GroupAddress,
    dpt: &str,
    com_object: u16,
    max_apdu: u16,
) -> Result<Configured, String> {
    let serial = serial_number
        .map(|serial| format!("\n            serial \"{}\"", zweidraehte_project::format_serial(&serial)))
        .unwrap_or_default();
    let fixture_package = FIXTURE_PACKAGE_ID;
    let fixture_catalog_item = FIXTURE_CATALOG_ITEM_ID;
    let source = format!(
        r#"ga test = {group}
net test : {dpt} {{ security plain }}
area {} conformance {{
    line {} main {{
        medium tp1
        device dut {{
            product package:"{fixture_package}"
            catalog_item "{fixture_catalog_item}"
            address {desired_address}{serial}
            max_apdu {max_apdu}
            object {com_object} {{ on test }}
        }}
    }}
}}
"#,
        desired_address.area(),
        desired_address.line(),
    );
    let authored = parse_fixture_project(source, "plain fixture")?;

    let id = ProjectDeviceId::new("dut").expect("literal is an identifier");
    let products = [(id.clone(), ProjectProduct::new(product))].into_iter().collect();
    let catalogs = ProjectMasterData::load_for(&products, None)
        .map_err(|error| format!("loading plain fixture catalog: {error}"))?;
    let plan = ProjectPlanner::new(&authored, &products)
        .with_keys(&FixtureKeySource::default())
        .with_master_data(&catalogs)
        .plan(std::slice::from_ref(&id), BatchSelection::Selected, FIXTURE_TASK)
        .map_err(|error| format!("planning plain project fixture: {error}"))?;
    let planned = plan.devices().first().ok_or_else(|| "plain project plan is empty".to_string())?;
    Configured::planned(planned)
}

/// What the fixture plans load: everything, so the plan lowers the
/// device's application data. Each scenario then loads or unloads its
/// own parts of it.
const FIXTURE_TASK: ProjectTask = ProjectTask::Load(DownloadOptions::from_bits(
    DownloadOptions::INDIVIDUAL_ADDRESS.bits()
        | DownloadOptions::APPLICATION.bits()
        | DownloadOptions::MEDIUM_CONFIGURATION.bits(),
));

fn scenario_bcu1_programmer_download<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        let desired = IndividualAddress::new(1, 0, 55);
        let group = GroupAddress::from_three_level(3, 1, 1);
        control.set_programming_mode(true).await.map_err(|error| format!("prog mode on: {error}"))?;

        let configured = plain_project_fixture(
            loose_fixture_product(&bcu1_product::generate_mtxml())?,
            desired,
            Some(bcu1_stack::SERIAL_NUMBER),
            group,
            "1.001",
            1,
            15,
        )?;
        let run = load(
            bus,
            &configured,
            DownloadOptions::APPLICATION,
            Target::ProgrammingButton,
            DeviceProgrammingState::default(),
            "BCU1 programming-button download",
        )
        .await?;
        run.require_mask(0x0012, "BCU1 programming-button download")?;

        let mut connection = bus.connect_device(desired).await.map_err(|error| format!("reconnect: {error}"))?;

        let association_offset = 0x0100 + definition_offset(bcu1_stack::definition().assoc_table_offset())?;
        let association = connection
            .memory_read(MemorySpace::Standard, u32::from(association_offset), 5)
            .await
            .map_err(|error| format!("association table: {error}"))?;

        close_quietly(connection).await;

        if association != [2, 0xFE, 0, 1, 1] {
            return Err(format!(
                "association table {association:02X?}, expected the unused-object placeholder and TSAP 1 -> ASAP 1"
            ));
        }

        let mut events = bus.group_events();
        control.trigger_group_write(1).await.map_err(|error| format!("trigger: {error}"))?;

        let telegram = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .map_err(|_| "no BCU1 group telegram after trigger".to_string())?
            .map_err(|error| format!("group events: {error}"))?;
        if telegram.group != group {
            return Err(format!("telegram on {}, expected {group}", telegram.group));
        }

        Ok(())
    })
}

// Each argument is one fixture-specific protocol field or key source. Keeping
// them explicit makes secure fixture differences visible at the call sites.
#[allow(clippy::too_many_arguments)]
async fn program_secure_fixture(
    bus: &KnxBus,
    control: &DutControl,
    product: SelectedProduct,
    serial_number: [u8; 6],
    group: GroupAddress,
    dpt: &str,
    com_object: u16,
    tool_key: [u8; 16],
    group_key: [u8; 16],
    max_apdu: u16,
    key_sources: SecureFixtureKeySources,
) -> Result<Run, String> {
    // Erase code 02 is the secure-device factory state: FDSK active,
    // Security Mode off, and IA 15.15.255. The commissioner must find the
    // serial and restore the project IA before loading the application.
    control.master_reset(2).await.map_err(|error| format!("factory reset: {error}"))?;

    let stale_group = GroupAddress::from_three_level(3, 7, 254);
    let mut stale_group_key = group_key;
    stale_group_key[0] ^= 0x5A;

    let fixture_package = FIXTURE_PACKAGE_ID;
    let fixture_catalog_item = FIXTURE_CATALOG_ITEM_ID;

    let project_source = |include_stale_group: bool| {
        let stale_declaration = if include_stale_group {
            format!(
                r#"ga stale = {stale_group}
net stale : {dpt} {{
    security authentication_confidentiality
}}
"#
            )
        } else {
            String::new()
        };
        let stale_sender_membership = if include_stale_group { "    on stale\n" } else { "" };
        let stale_object_membership = if include_stale_group { "                also on stale\n" } else { "" };

        format!(
            r#"ga test = {group}
net test : {dpt} {{
    security authentication_confidentiality
}}
{stale_declaration}

external_sender conformance_client {{
    address {}
    data_secure enabled
    on test
{stale_sender_membership}}}

area 1 conformance {{
    line 0 main {{
        medium tp1

        device dut {{
            product package:"{fixture_package}"
            catalog_item "{fixture_catalog_item}"
            address {}
            serial "{}"
            max_apdu {max_apdu}
            data_secure enabled

            object {com_object} {{
                on test
{stale_object_membership}                flags {{
                    communication true
                    transmit true
                }}
            }}
        }}
    }}
}}
"#,
            tester_ia(),
            dut_ia(),
            zweidraehte_project::format_serial(&serial_number),
        )
    };

    // Start from two real secured group addresses and then remove one from the
    // desired project. Both PID 53 rows therefore refer to valid, sorted Group
    // Address Table TSAPs as required by 03/05/01 §6.3.7. This catches stale
    // active rows without manufacturing an invalid table entry.
    let authored_with_stale = parse_fixture_project(project_source(true), "two-group secure fixture")?;
    let authored = parse_fixture_project(project_source(false), "one-group secure fixture")?;
    let products = [(ProjectDeviceId::new("dut").expect("literal is an identifier"), ProjectProduct::new(product))]
        .into_iter()
        .collect();
    let group_keys = [(group, group_key), (stale_group, stale_group_key)];
    let source_group_keys = [("test", group_key), ("stale", stale_group_key)];
    let keyring = fixture_keyring(serial_number, tool_key, &group_keys);
    let direct = FixtureKeySource::secure(tool_key, &source_group_keys);

    let empty = FixtureKeySource::default();

    let catalogs = ProjectMasterData::load_for(&products, None)
        .map_err(|error| format!("loading secure fixture catalog: {error}"))?;

    let selected = [ProjectDeviceId::new("dut").expect("literal is an identifier")];
    let selection = BatchSelection::Selected;

    let (source, imported) = match key_sources {
        SecureFixtureKeySources::Direct => (&direct as &dyn KeyMaterialSource, None),
        SecureFixtureKeySources::KeyringOnly => (&empty as &dyn KeyMaterialSource, Some(&keyring)),
        SecureFixtureKeySources::MatchingProjectAndKeyring => (&direct as &dyn KeyMaterialSource, Some(&keyring)),
        SecureFixtureKeySources::RejectedConflictThenKeyring => {
            let mut conflicting_key = group_key;
            conflicting_key[0] ^= 0xFF;

            let conflicting =
                FixtureKeySource::secure(tool_key, &[("test", conflicting_key), ("stale", stale_group_key)]);
            if ProjectPlanner::new(&authored_with_stale, &products)
                .with_keys(&conflicting)
                .with_keyring(&keyring)
                .with_master_data(&catalogs)
                .plan(&selected, selection, FIXTURE_TASK)
                .is_ok()
            {
                return Err("conflicting project and keyring group keys were accepted".to_string());
            }

            (&empty as &dyn KeyMaterialSource, Some(&keyring))
        }
    };

    let plan = |project: &AuthoredProject| {
        let mut planner = ProjectPlanner::new(project, &products).with_keys(source).with_master_data(&catalogs);

        if let Some(imported) = imported {
            planner = planner.with_keyring(imported);
        }

        let batch = planner
            .plan(&selected, selection, FIXTURE_TASK)
            .map_err(|error| format!("planning secure project fixture: {error}"))?;
        let planned = batch.devices().first().ok_or_else(|| "secure project plan is empty".to_string())?;

        Configured::planned(planned)
    };
    let initial_device = plan(&authored_with_stale)?;
    let replacement_device = plan(&authored)?;

    let first = load(
        bus,
        &initial_device,
        DownloadOptions::APPLICATION,
        Target::Serial(serial_number),
        DeviceProgrammingState::default(),
        "first secure commission",
    )
    .await?;
    if !first.secured {
        return Err("the secure commission did not authenticate the factory device".to_string());
    }

    // Confirm that the initial project really exercised both valid rows before
    // testing replacement. This assertion also guards the project/key-source
    // fixture against silently losing its additional membership.
    tokio::time::sleep(Duration::from_millis(1_100)).await;

    let mut connection =
        bus.connect_device(dut_ia()).await.map_err(|error| format!("initial table check sync: {error}"))?;
    let initial_table_check = async {
        let count = connection
            .property_read(
                PropertyAddress::Extended {
                    object_type: InterfaceObjectType::Security,
                    object_instance: 1,
                    property_id: pid::security::GROUP_KEY_TABLE,
                },
                0,
                1,
            )
            .await
            .map_err(|error| format!("reading initial PID 53 count: {error}"))?;
        if count != 2u16.to_be_bytes() {
            return Err(format!("initial PID 53 count {count:02X?}, expected two rows"));
        }

        let mode = connection
            .function_property_state_read(
                PropertyAddress::Extended {
                    object_type: InterfaceObjectType::Security,
                    object_instance: 1,
                    property_id: pid::security::SECURITY_MODE,
                },
                &[0, 0],
            )
            .await
            .map_err(|error| format!("reading initial Security Mode: {error}"))?;
        if mode.return_code != 0 || mode.data != [0, 1] {
            return Err(format!(
                "initial Security Mode response code {:02X}, data {:02X?}; expected enabled",
                mode.return_code, mode.data
            ));
        }

        Ok(())
    }
    .await;

    close_quietly(connection).await;
    initial_table_check?;

    // Reboot, then use the same persisted tool key for a complete second
    // invocation whose valid project now contains one secured group address.
    // The client intentionally omits PID 53's spec-defined element-zero reset
    // for bench-device compatibility, so Security IO unload must still make
    // the removed row inactive before the replacement is streamed.
    control.power_cycle().await.map_err(|error| format!("power cycle: {error}"))?;
    tokio::time::sleep(Duration::from_millis(1_100)).await;

    // The second load starts from what the first one recorded, as a
    // project's programming record would carry it.
    let repeated = load(
        bus,
        &replacement_device,
        DownloadOptions::APPLICATION,
        Target::Configured,
        first.state.clone(),
        "repeat secure download",
    )
    .await?;
    if !repeated.secured {
        return Err("the repeated download did not manage the device securely".to_string());
    }

    tokio::time::sleep(Duration::from_millis(1_100)).await;

    let mut connection =
        bus.connect_device(dut_ia()).await.map_err(|error| format!("replacement check sync: {error}"))?;
    let replacement_check = async {
        let count = connection
            .property_read(
                PropertyAddress::Extended {
                    object_type: InterfaceObjectType::Security,
                    object_instance: 1,
                    property_id: pid::security::GROUP_KEY_TABLE,
                },
                0,
                1,
            )
            .await
            .map_err(|error| format!("reading replaced PID 53 count: {error}"))?;
        if count != 1u16.to_be_bytes() {
            return Err(format!("replaced PID 53 count {count:02X?}, expected one row"));
        }

        Ok(())
    }
    .await;

    close_quietly(connection).await;
    replacement_check?;

    // The load task programs one target and deliberately does not mutate the
    // caller-wide group-security context. Install the resolved fixture key in
    // this conformance client's receiver before asking it to authenticate the
    // device's secured telegram. The low-level secure scenarios establish the
    // same boundary explicitly.
    bus.set_group_key(group, group_key)
        .await
        .map_err(|error| format!("installing the local secure-group receive key: {error}"))?;

    Ok(repeated)
}

fn scenario_system7_secure_programmer<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        const TOOL_KEY: [u8; 16] = [0x72; 16];
        const GROUP_KEY: [u8; 16] = [0x73; 16];

        let group = GroupAddress::from_three_level(3, 4, 5);
        let run = program_secure_fixture(
            bus,
            control,
            loose_fixture_product(&system7_product::generate_secure_mtxml()?)?,
            zweidraehte_conformance::dut::system7_secure_stack::device_info::SERIAL_NUMBER,
            group,
            "5.010",
            3,
            TOOL_KEY,
            GROUP_KEY,
            254,
            SecureFixtureKeySources::MatchingProjectAndKeyring,
        )
        .await?;
        run.require_mask(0x0705, "secure System 7")?;
        verify_secure_group_trigger(bus, control, group, 3).await
    })
}

fn scenario_system_b_secure_programmer<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        const TOOL_KEY: [u8; 16] = [0xB2; 16];
        const GROUP_KEY: [u8; 16] = [0xB3; 16];

        let group = GroupAddress::from_three_level(3, 4, 6);
        let fixture =
            generated_fixture_product(system_b_product::generate_secure_output()?, "secure System B fixture")?;
        let run = program_secure_fixture(
            bus,
            control,
            fixture,
            zweidraehte_conformance::dut::systemb_secure_stack::SECURE_SERIAL_NUMBER,
            group,
            "1.001",
            1,
            TOOL_KEY,
            GROUP_KEY,
            254,
            SecureFixtureKeySources::KeyringOnly,
        )
        .await?;
        run.require_mask(0x07B0, "secure System B")?;
        verify_secure_group_trigger(bus, control, group, 1).await
    })
}

fn scenario_bcu2_secure_programmer<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        const TOOL_KEY: [u8; 16] = [0x22; 16];
        const GROUP_KEY: [u8; 16] = [0x23; 16];

        let group = GroupAddress::from_three_level(3, 5, 1);
        let run = program_secure_fixture(
            bus,
            control,
            loose_fixture_product(&bcu2_light_switch_product::generate_secure_mtxml()?)?,
            bcu2_stack::SERIAL_NUMBER,
            group,
            "1.001",
            0,
            TOOL_KEY,
            GROUP_KEY,
            40,
            SecureFixtureKeySources::RejectedConflictThenKeyring,
        )
        .await?;
        run.require_mask(0x0021, "secure BCU2")?;
        verify_secure_group_trigger(bus, control, group, 0).await
    })
}

fn scenario_micro_s7_secure_programmer<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        const TOOL_KEY: [u8; 16] = [0x77; 16];
        const GROUP_KEY: [u8; 16] = [0x78; 16];

        let group = GroupAddress::from_three_level(3, 5, 2);
        let run = program_secure_fixture(
            bus,
            control,
            loose_fixture_product(&micro_system7_product::generate_secure_mtxml()?)?,
            micro_system7_stack::SERIAL_NUMBER,
            group,
            "5.010",
            3,
            TOOL_KEY,
            GROUP_KEY,
            40,
            SecureFixtureKeySources::Direct,
        )
        .await?;
        run.require_mask(0x0705, "secure micro System 7")?;
        verify_secure_group_trigger(bus, control, group, 3).await
    })
}

async fn verify_secure_group_trigger(
    bus: &KnxBus,
    control: &DutControl,
    group: GroupAddress,
    com_object: u16,
) -> Result<(), String> {
    let mut events = bus.group_events();
    control.trigger_group_write(com_object).await.map_err(|error| format!("secure group trigger: {error}"))?;

    let telegram = tokio::time::timeout(Duration::from_secs(2), events.recv())
        .await
        .map_err(|_| "no secure group telegram after trigger".to_string())?
        .map_err(|error| format!("secure group events: {error}"))?;
    if telegram.group != group || !telegram.secured {
        return Err(format!("unexpected secure group telegram: {telegram:?}"));
    }

    Ok(())
}

// ============================================================================
// Project batches
// ============================================================================
//
// The scenarios above drive the load task directly. These run the path the
// CLI and TUI use: a project on disk whose product is a stored package,
// `ProjectProgramming::execute` with its own bus, the journal it writes, and
// the programming status computed from that journal.

/// A project directory holding `project.knx`, its package store and its key
/// and state files.
struct ProjectFixture {
    _directory: tempfile::TempDir,
    path: std::path::PathBuf,
}

impl ProjectFixture {
    /// Store `output` as an unsigned package, write the project `source`
    /// renders for its catalogue item, initialize keys and state, and let
    /// `keys` add credentials.
    fn new(
        output: &KnxprodOutput,
        source: impl FnOnce(&str) -> String,
        keys: impl FnOnce(&mut zweidraehte_project::ProjectKeys<'_>) -> Result<(), String>,
    ) -> Result<Self, String> {
        let directory = tempfile::tempdir().map_err(|error| format!("project directory: {error}"))?;
        let path = directory.path().join("project.knx");
        let packages =
            zweidraehte_ets_files::archive::PackageStore::new(directory.path().join(".zweidraehte/packages"));
        let imported =
            packages.import_bytes(&unsigned_knxprod(output)?).map_err(|error| format!("package import: {error}"))?;

        let [leaf] = imported.package.leaves().collect::<Vec<_>>()[..] else {
            return Err("the fixture package must hold one catalogue item".to_string());
        };

        let product = format!(
            r#"product package:"{}"
            catalog_item "{}""#,
            leaf.selector.package, leaf.selector.catalog_item_id
        );
        std::fs::write(&path, source(&product)).map_err(|error| format!("writing project.knx: {error}"))?;

        let store = ProjectStore::open(&path)
            .and_then(ProjectStore::initialize)
            .map_err(|error| format!("initializing the project: {error}"))?;
        let mut writer = store.into_writer().map_err(|error| format!("project writer: {error}"))?;
        keys(&mut writer.keys_mut().ok_or_else(|| "initialized project has no keys".to_string())?)?;
        drop(writer);

        Ok(Self { _directory: directory, path })
    }

    fn store(&self) -> Result<ProjectStore, String> {
        ProjectStore::open(&self.path).map_err(|error| format!("opening the project: {error}"))
    }

    /// Run `task` on the `dut` device as a project batch, on a bus of its own
    /// that the batch connects and disconnects.
    async fn run(&self, control: &DutControl, task: ProjectTask) -> Result<ProjectBatchReport, String> {
        let selected = [ProjectDeviceId::new("dut").expect("literal is an identifier")];
        let request = ProjectInputRequest::new(&selected, BatchSelection::Selected, task);
        let inputs = ProjectOperationInputs::load(self.store()?, request, || Ok(None))
            .map_err(|error| format!("loading project inputs: {error}"))?;
        let mut programming = inputs.into_programming().map_err(|error| format!("planning the batch: {error}"))?;

        let mut policy = ProgrammingPolicy::default();
        policy.generate_missing_tool_keys = true;
        programming.set_policy(policy);

        let connector = control.connector().await.map_err(|error| format!("lending a connector: {error}"))?;
        programming
            .execute(
                |security| {
                    std::future::ready(Ok(KnxBus::builder()
                        .with_security(security)
                        .attach(connector, ConnectorInfo::new(tester_ia(), 254))))
                },
                &mut (),
            )
            .await
            .map_err(|error| format!("project batch: {error}"))
    }

    /// The `dut` device's programming status, computed from the journal
    /// as `status` and the TUI compute it.
    fn status(&self) -> Result<DeviceProgrammingStatus, String> {
        let request = ProjectStatusRequest::new(&self.path);
        let inputs = ProjectStatusCache::default()
            .load(request, || Ok(None), |_, _, _| {})
            .map_err(|error| format!("loading status inputs: {error}"))?;
        let snapshot = inputs.snapshot().map_err(|error| format!("computing status: {error}"))?;

        let id = ProjectDeviceId::new("dut").expect("literal is an identifier");
        snapshot.view().statuses.get(&id).copied().ok_or_else(|| "no status for `dut`".to_string())
    }

    fn record(&self) -> Result<Option<DeviceProgrammingRecord>, String> {
        Ok(self.store()?.state().and_then(|state| state.programming("dut")).cloned())
    }
}

/// An unsigned `.knxprod` of the generated catalogue, hardware and
/// application documents. A project imports such a package as Unsigned.
fn unsigned_knxprod(output: &KnxprodOutput) -> Result<Vec<u8>, String> {
    use std::io::Write as _;

    let manufacturer = format!("M-{}", output.manufacturer_id);

    let mut archive = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    let entries = [
        (format!("{manufacturer}/Catalog.xml"), output.catalog.as_str()),
        (format!("{manufacturer}/Hardware.xml"), output.hardware.as_str()),
    ]
    .into_iter()
    .chain(output.application_programs.iter().map(|(id, xml)| (format!("{manufacturer}/{id}.xml"), xml.as_str())));

    for (name, contents) in entries {
        archive.start_file(name, options).map_err(|error| format!("package entry: {error}"))?;
        archive.write_all(contents.as_bytes()).map_err(|error| format!("package entry: {error}"))?;
    }

    Ok(archive.finish().map_err(|error| format!("package: {error}"))?.into_inner())
}

/// The one device report of a batch that programmed `dut`.
fn only_device(report: &ProjectBatchReport, context: &str) -> Result<DeviceProgrammingState, String> {
    match &report.devices[..] {
        [device] => Ok(device.state.clone()),
        devices => Err(format!("{context}: the batch programmed {} devices, expected one", devices.len())),
    }
}

/// Update a plain System B device from factory state through the project
/// batch, check the journal makes it current, update it again without a
/// change, then unload it completely.
fn scenario_system_b_project_batch<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        let group = GroupAddress::from_three_level(4, 2, 7);
        let serial = zweidraehte_project::format_serial(&systemb_stack::device_info::SERIAL_NUMBER);
        let address = dut_ia();
        let fixture = ProjectFixture::new(
            &system_b_product::generate_output()?,
            |product| {
                format!(
                    r#"ga test = {group}
net test : 1.001 {{ security plain }}
area {} conformance {{
    line {} main {{
        medium tp1
        device dut {{
            {product}
            address {address}
            serial "{serial}"
            max_apdu 254
            object 1 {{ on test }}
        }}
    }}
}}
"#,
                    address.area(),
                    address.line(),
                )
            },
            |_| Ok(()),
        )?;

        let report = fixture.run(control, ProjectTask::Update).await?;

        let state = only_device(&report, "first update")?;
        if !(state.individual_address_loaded && state.application_program_loaded) {
            return Err(format!("first update left parts unloaded: {state:?}"));
        }

        let record = fixture.record()?.ok_or_else(|| "the batch journaled no programming record".to_string())?;
        if record.association_entry_size.is_none() || record.loaded_builds.is_empty() {
            return Err(format!("the record lacks the row width or build digests: {record:?}"));
        }

        let status = fixture.status()?;
        if !status.is_complete() {
            return Err(format!("a freshly loaded device is not current: {status:?}"));
        }

        // The device runs what the project loaded.
        let mut events = bus.group_events();
        control.trigger_group_write(1).await.map_err(|error| format!("trigger: {error}"))?;

        let telegram = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .map_err(|_| "no group telegram after the project batch".to_string())?
            .map_err(|error| format!("group events: {error}"))?;
        if telegram.group != group {
            return Err(format!("telegram on {}, expected {group}", telegram.group));
        }

        // A current device is left alone.
        let report = fixture.run(control, ProjectTask::Update).await?;
        if report.devices.iter().any(|device| !device.options.is_empty()) {
            return Err(format!("updating a current device loaded {:?}", report.devices[0].options));
        }

        let report = fixture
            .run(control, ProjectTask::Unload(DownloadOptions::APPLICATION | DownloadOptions::NETWORK_CONFIGURATION))
            .await?;

        let state = only_device(&report, "complete unload")?;
        if state.individual_address_loaded || state.application_program_loaded {
            return Err(format!("the complete unload left parts loaded: {state:?}"));
        }

        let status = fixture.status()?;
        if status.individual_address || status.application_program {
            return Err(format!("an unloaded device still counts as current: {status:?}"));
        }

        Ok(())
    })
}

/// Commission a factory-fresh secure System B device through the project
/// batch: the batch generates the Tool Key, the load replaces the FDSK with
/// it, and the device sends secured group telegrams under the project's
/// group key.
fn scenario_system_b_secure_project_batch<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        const GROUP_KEY: [u8; 16] = [0xB5; 16];

        let group = GroupAddress::from_three_level(3, 4, 7);
        let serial = zweidraehte_project::format_serial(
            &zweidraehte_conformance::dut::systemb_secure_stack::SECURE_SERIAL_NUMBER,
        );
        let address = dut_ia();
        let tester = tester_ia();
        let hex = |key: [u8; 16]| key.iter().map(|byte| format!("{byte:02X}")).collect::<String>();

        // Erase code 02 is the secure-device factory state: FDSK active,
        // Security Mode off, and the unloaded individual address.
        control.master_reset(2).await.map_err(|error| format!("factory reset: {error}"))?;

        let fixture = ProjectFixture::new(
            &system_b_product::generate_secure_output()?,
            |product| {
                format!(
                    r#"ga test = {group}
net test : 1.001 {{
    security authentication_confidentiality
}}

external_sender conformance_client {{
    address {tester}
    data_secure enabled
    on test
}}

area {} conformance {{
    line {} main {{
        medium tp1
        device dut {{
            {product}
            address {address}
            serial "{serial}"
            max_apdu 254
            data_secure enabled
            object 1 {{
                on test
                flags {{
                    communication true
                    transmit true
                }}
            }}
        }}
    }}
}}
"#,
                    address.area(),
                    address.line(),
                )
            },
            |keys| {
                keys.put_device_fdsk("dut", &hex(SECURE_FDSK), KeyOrigin::Manual)
                    .and_then(|()| keys.put_group_key("test", KeyEpoch(1), &hex(GROUP_KEY), KeyOrigin::Manual, true))
                    .map_err(|error| format!("seeding project keys: {error}"))
            },
        )?;

        let report = fixture.run(control, ProjectTask::Update).await?;

        let state = only_device(&report, "secure update")?;
        if !(state.individual_address_loaded && state.application_program_loaded) {
            return Err(format!("the secure update left parts unloaded: {state:?}"));
        }

        let record = fixture.record()?.ok_or_else(|| "the batch journaled no programming record".to_string())?;
        if !matches!(record.loaded_key, zweidraehte_project::LoadedKeyRecord::Key { .. }) {
            return Err(format!("the device is not recorded under a tool key: {:?}", record.loaded_key));
        }

        if !record.loaded_credentials.iter().any(|credential| credential.id.kind == KeyKind::GroupKey) {
            return Err("the record carries no group-key commitment".to_string());
        }

        let status = fixture.status()?;
        if !status.is_complete() {
            return Err(format!("a freshly loaded secure device is not current: {status:?}"));
        }

        // The raised sending sequence number is journaled for the device's
        // receivers.
        let outgoing = fixture
            .store()?
            .state()
            .and_then(|state| state.devices.get(&serial).map(|observed| observed.outgoing_next));
        if !outgoing.is_some_and(|next| next > 1 << 37) {
            return Err(format!("no raised sending sequence number was journaled: {outgoing:?}"));
        }

        bus.set_group_key(group, GROUP_KEY).await.map_err(|error| format!("installing the receive key: {error}"))?;
        verify_secure_group_trigger(bus, control, group, 1).await
    })
}

fn definition_offset(offset: usize) -> Result<u16, String> {
    u16::try_from(offset).map_err(|_| "BCU1 table offset does not fit the address space".to_string())
}

// ============================================================================
// Scenarios
// ============================================================================

fn scenario_system7_descriptor<'a>(
    bus: &'a KnxBus,
    _control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        let mut conn = bus.connect_device(dut_ia()).await.map_err(|e| format!("connect: {e}"))?;
        let result = conn.device_descriptor_read(0).await;

        close_quietly(conn).await;

        let descriptor = result.map_err(|e| format!("descriptor read: {e}"))?;
        if descriptor != [0x07, 0x05] {
            return Err(format!("descriptor {descriptor:02X?}, expected mask 0705"));
        }

        Ok(())
    })
}

fn scenario_system7_programming_mode_addressing<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        let new_ia = IndividualAddress::new(1, 0, 66);

        control.set_programming_mode(true).await.map_err(|e| format!("prog mode on: {e}"))?;
        let nm = bus.network_management();
        nm.write_individual_address(AddressTarget::ProgrammingMode, new_ia, Protection::Plain)
            .await
            .map_err(|e| format!("IA write: {e}"))?;
        control.set_programming_mode(false).await.map_err(|e| format!("prog mode off: {e}"))?;

        // The device must now answer connected management on its new
        // address — the strongest form of "the write landed".
        let mut conn = bus.connect_device(new_ia).await.map_err(|e| format!("connect at new IA: {e}"))?;
        let result = conn.device_descriptor_read(0).await;
        close_quietly(conn).await;
        result.map_err(|e| format!("descriptor at new IA: {e}"))?;
        Ok(())
    })
}

fn scenario_system7_full_download<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        let rewired_ga = GroupAddress::from_three_level(3, 1, 1);

        // The three layers, exactly as ETS has them: the mask from
        // master data, the product from its (generated) product file,
        // and the project from what this test wants.
        let configured = plain_project_fixture(
            loose_fixture_product(&system7_product::generate_mtxml()?)?,
            dut_ia(),
            Some(system7_stack::device_info::SERIAL_NUMBER),
            rewired_ga,
            "1.001",
            1,
            254,
        )?;
        let run = load(
            bus,
            &configured,
            DownloadOptions::APPLICATION,
            Target::Serial(system7_stack::device_info::SERIAL_NUMBER),
            DeviceProgrammingState::default(),
            "System 7 download",
        )
        .await?;
        run.require_mask(0x0705, "System 7 download")?;
        assert_load_control_path(&run, configured.load_control_path("MV-0705")?, "System 7 download")?;

        // The procedure ended in a restart — the DUT respawned from
        // its flushed state. Everything must have survived the reboot.
        let mut conn = bus.connect_device(dut_ia()).await.map_err(|e| format!("reconnect: {e}"))?;
        let checks = async {
            let states =
                conn.memory_read(MemorySpace::Standard, 0xB6EA, 3).await.map_err(|e| format!("load states: {e}"))?;
            if states != [u8::from(LoadState::Loaded); 3] {
                return Err(format!("load states {states:02X?}, expected all Loaded"));
            }

            // ADT: length 2 for the IA and one group address.
            let adt = conn.memory_read(MemorySpace::Standard, 0x4000, 5).await.map_err(|e| format!("ADT read: {e}"))?;
            if adt != [2, 0x10, 0x01, 0x19, 0x01] {
                return Err(format!("ADT {adt:02X?}, expected [02 10 01 19 01]"));
            }

            // AST: the single link, TSAP 1 → object 1.
            let ast = conn.memory_read(MemorySpace::Standard, 0x4100, 3).await.map_err(|e| format!("AST read: {e}"))?;
            if ast != [1, 1, 1] {
                return Err(format!("AST {ast:02X?}, expected [01 01 01]"));
            }

            // COT: built from the product file's object definitions,
            // so ASAP 1 carries the flags the generator declared.
            let cot =
                conn.memory_read(MemorySpace::Standard, 0x4200, 11).await.map_err(|e| format!("COT read: {e}"))?;
            if cot[0] < 2 {
                return Err(format!("COT count {} covers no objects", cot[0]));
            }

            if cot[9] == 0 {
                return Err("COT object 1 has no flags — the product's definitions did not land".to_string());
            }

            Ok(())
        }
        .await;

        close_quietly(conn).await;
        checks?;

        // And the wiring is *live*: the DUT transmitting on ASAP 1
        // must now hit the rewired group address — its own tables did
        // the TSAP lookup.
        let mut events = bus.group_events();
        control.trigger_group_write(1).await.map_err(|e| format!("trigger: {e}"))?;

        let telegram = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .map_err(|_| "no group telegram after trigger".to_string())?
            .map_err(|e| format!("group events: {e}"))?;
        if telegram.group != rewired_ga || telegram.service != GroupService::Write {
            return Err(format!("unexpected telegram {:?} on {}", telegram.service, telegram.group));
        }

        Ok(())
    })
}

fn scenario_system7_unload_all<'a>(
    bus: &'a KnxBus,
    _control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        // Capture the table before the unload owns the connection so the
        // retention check covers the unload itself.
        let mut conn = bus.connect_device(dut_ia()).await.map_err(|e| format!("connect: {e}"))?;
        let original_adt =
            conn.memory_read(MemorySpace::Standard, 0x4000, 3).await.map_err(|e| format!("original ADT read: {e}"));

        close_quietly(conn).await;

        let original_adt = original_adt?;

        let configured = plain_project_fixture(
            loose_fixture_product(&system7_product::generate_mtxml()?)?,
            dut_ia(),
            Some(system7_stack::device_info::SERIAL_NUMBER),
            GroupAddress::from_three_level(3, 1, 1),
            "1.001",
            1,
            254,
        )?;
        let run = unload(bus, &configured, DownloadOptions::APPLICATION, "System 7 unload").await?;
        assert_load_control_path(&run, configured.load_control_path("MV-0705")?, "System 7 unload")?;

        let mut conn = bus.connect_device(dut_ia()).await.map_err(|e| format!("reconnect: {e}"))?;
        let result = async {
            let states =
                conn.memory_read(MemorySpace::Standard, 0xB6EA, 4).await.map_err(|e| format!("load states: {e}"))?;
            if states != [u8::from(LoadState::Unloaded); 4] {
                return Err(format!("load states {states:02X?}, expected all Unloaded"));
            }

            // Unload invalidates the table while retaining its bytes, including
            // the IA slot needed to keep this connection alive.
            let adt = conn.memory_read(MemorySpace::Standard, 0x4000, 3).await.map_err(|e| format!("ADT read: {e}"))?;
            if adt != original_adt {
                return Err(format!("ADT head {adt:02X?}, expected retained {original_adt:02X?}"));
            }

            Ok(())
        }
        .await;

        close_quietly(conn).await;

        result
    })
}

fn scenario_system7_oversized_segment<'a>(
    bus: &'a KnxBus,
    _control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        let mut conn = bus.connect_device(dut_ia()).await.map_err(|e| format!("connect: {e}"))?;
        // This is deliberately not an executable commissioning plan: a valid
        // compiler must reject or avoid this allocation. Drive the protocol
        // records directly so malformed test traffic cannot escape through a
        // public project-programming API.
        let result =
            raw_memory_oversized_segment(&mut conn, AbsSegment::eeprom(0x4000, 255), "System 7 oversized segment")
                .await;
        close_quietly(conn).await;
        result
    })
}

// ============================================================================
// BCU2 scenarios
// ============================================================================
//
// The BCU2 DUT is the no-async `zweidraehte-microdevice` stack behind
// `conformance-dut-bcu2`. Its download is the MV-0020 mask template
// end-to-end: authorize on connect, cycle machine 3 over
// PID_LOAD_STATE_CONTROL with its task records, then bracket the
// verify-mode memory phase over 0100h–046Fh with RunError and restart.
// This is the software closure of
// BCU2_PLAN.md's "end-to-end hardware test pending".

/// Security is a Profile Module which may be composed with a base mask;
/// 0021h does not mean that every application download is secure. Keep mask
/// selection independent from the application's security declaration so the
/// secure-capable DUT exercises both ordinary and secure configuration.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Bcu2Target {
    Mask0020,
    Mask0021,
}

impl Bcu2Target {
    const fn mask_version(self) -> u16 {
        match self {
            Self::Mask0020 => 0x0020,
            Self::Mask0021 => 0x0021,
        }
    }

    const fn max_apdu(self) -> u16 {
        match self {
            Self::Mask0020 => 15,
            Self::Mask0021 => 40,
        }
    }

    fn product_mtxml(self) -> Result<String, String> {
        match self {
            Self::Mask0020 => bcu2_product::generate_mtxml(),
            Self::Mask0021 => bcu2_product::generate_plain_0021_mtxml(),
        }
    }

    fn light_switch_mtxml(self) -> Result<String, String> {
        match self {
            Self::Mask0020 => bcu2_light_switch_product::generate_mtxml(),
            Self::Mask0021 => bcu2_light_switch_product::generate_plain_0021_mtxml(),
        }
    }
}

fn scenario_bcu2_descriptor<'a>(
    bus: &'a KnxBus,
    _control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(run_bcu2_descriptor(bus, Bcu2Target::Mask0020))
}

fn scenario_bcu2_0021_descriptor<'a>(
    bus: &'a KnxBus,
    _control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(run_bcu2_descriptor(bus, Bcu2Target::Mask0021))
}

async fn run_bcu2_descriptor(bus: &KnxBus, target: Bcu2Target) -> Result<(), String> {
    let mut conn = bus.connect_device(dut_ia()).await.map_err(|e| format!("connect: {e}"))?;
    let result = async {
        let descriptor = conn.device_descriptor_read(0).await.map_err(|e| format!("descriptor read: {e}"))?;

        let expected = target.mask_version().to_be_bytes();
        if descriptor != expected {
            return Err(format!("descriptor {descriptor:02X?}, expected mask {:04X}", target.mask_version()));
        }

        // Volume 9 calls 0115h UsrSavPtr. The ETS mask fixtures use
        // 48h there, alongside the factory level-0 authorization key.
        let user_save =
            conn.memory_read(MemorySpace::Standard, 0x0115, 1).await.map_err(|e| format!("UsrSavPtr: {e}"))?;
        if user_save != [0x48] {
            return Err(format!("UsrSavPtr {user_save:02X?}, expected 48h"));
        }

        let level = conn.authorize(&[0xFF; 4]).await.map_err(|e| format!("authorize: {e}"))?;
        if level != 0 {
            return Err(format!("authorize granted level {level}, expected 0"));
        }

        Ok(())
    }
    .await;

    close_quietly(conn).await;

    result
}

fn scenario_bcu2_required_properties<'a>(
    bus: &'a KnxBus,
    _control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    type RequiredProperty<'a> = (u8, u16, &'a [u8], &'a [u8], &'a str);

    Box::pin(async move {
        let values: &[RequiredProperty<'_>] = &[
            // The MCU has no EMI, so its eight service-disable bits remain
            // set even when a client writes a different high octet.
            (0, pid::SERVICE_CONTROL, &[0xA5, 0x04], &[0xFF, 0x04], "Service Control"),
            (0, pid::PORT_CONFIGURATION, &[0x5A], &[0x5A], "Port Configuration"),
            (0, pid::POLL_GROUP_SETTINGS, &[0x12, 0x34, 0x8A], &[0x12, 0x34, 0x8A], "Poll Group Settings"),
            (3, pid::PEI_TYPE, &[0x11], &[0x11], "application PEI Type"),
        ];

        let mut conn = bus.connect_device(dut_ia()).await.map_err(|e| format!("connect: {e}"))?;
        let result = async {
            let level = conn.authorize(&[0xFF; 4]).await.map_err(|e| format!("authorize: {e}"))?;
            if level != 0 {
                return Err(format!("authorize granted level {level}, expected 0"));
            }

            for &(object, property, written, expected, name) in values {
                conn.property_write(
                    PropertyAddress::indexed(object, property).expect("PID fits one octet"),
                    1,
                    1,
                    written,
                )
                .await
                .map_err(|e| format!("write {name}: {e}"))?;

                let actual = conn
                    .property_read(PropertyAddress::indexed(object, property).expect("PID fits one octet"), 1, 1)
                    .await
                    .map_err(|e| format!("read {name}: {e}"))?;
                if actual != expected {
                    return Err(format!("{name} readback {actual:02X?}, expected {expected:02X?}"));
                }
            }

            // The Device Object reports the physically connected PEI. This
            // MCU has none; object 3 above stores the application's required
            // PEI independently.
            let actual_pei = conn
                .property_read(PropertyAddress::indexed(0, pid::PEI_TYPE).expect("PID fits one octet"), 1, 1)
                .await
                .map_err(|e| format!("device PEI: {e}"))?;
            if actual_pei != [0] {
                return Err(format!("device PEI {actual_pei:02X?}, expected none"));
            }

            conn.restart().await.map_err(|e| format!("restart: {e}"))
        }
        .await;

        close_quietly(conn).await;
        result?;

        let mut conn = bus.connect_device(dut_ia()).await.map_err(|e| format!("reconnect: {e}"))?;
        let result = async {
            for &(object, property, _, expected, name) in values {
                let actual = conn
                    .property_read(PropertyAddress::indexed(object, property).expect("PID fits one octet"), 1, 1)
                    .await
                    .map_err(|e| format!("read persisted {name}: {e}"))?;
                if actual != expected {
                    return Err(format!("persisted {name} {actual:02X?}, expected {expected:02X?}"));
                }
            }

            Ok(())
        }
        .await;

        close_quietly(conn).await;

        result
    })
}

fn scenario_bcu2_programming_mode_addressing<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        let new_ia = IndividualAddress::new(1, 0, 77);

        control.set_programming_mode(true).await.map_err(|e| format!("prog mode on: {e}"))?;

        let nm = bus.network_management();
        nm.write_individual_address(AddressTarget::ProgrammingMode, new_ia, Protection::Plain)
            .await
            .map_err(|e| format!("IA write: {e}"))?;
        control.set_programming_mode(false).await.map_err(|e| format!("prog mode off: {e}"))?;

        // On a BCU2 the IA lives inside the address table at 0117h —
        // connected management at the new address proves the write,
        // a memory read shows where it landed.
        let mut conn = bus.connect_device(new_ia).await.map_err(|e| format!("connect at new IA: {e}"))?;
        let result = async {
            let slot =
                conn.memory_read(MemorySpace::Standard, 0x0117, 2).await.map_err(|e| format!("IA slot read: {e}"))?;
            if slot != new_ia.as_bytes() {
                return Err(format!("IA slot {slot:02X?}, expected {:02X?}", new_ia.as_bytes()));
            }

            Ok(())
        }
        .await;

        close_quietly(conn).await;

        result
    })
}

fn scenario_bcu2_full_download<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(run_bcu2_full_download(bus, control, Bcu2Target::Mask0020))
}

fn scenario_bcu2_0021_full_download<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(run_bcu2_full_download(bus, control, Bcu2Target::Mask0021))
}

async fn run_bcu2_full_download(bus: &KnxBus, control: &DutControl, target: Bcu2Target) -> Result<(), String> {
    let rewired_ga = GroupAddress::from_three_level(3, 1, 1);

    if target == Bcu2Target::Mask0021 {
        reset_secure_fixture(bus, control, &bcu2_stack::SERIAL_NUMBER).await?;
    }

    let configured = plain_project_fixture(
        loose_fixture_product(&target.product_mtxml()?)?,
        dut_ia(),
        Some(bcu2_stack::SERIAL_NUMBER),
        rewired_ga,
        "1.001",
        3,
        target.max_apdu(),
    )?;
    let run = load(
        bus,
        &configured,
        DownloadOptions::APPLICATION,
        Target::Serial(bcu2_stack::SERIAL_NUMBER),
        DeviceProgrammingState::default(),
        "BCU2 download",
    )
    .await?;
    run.require_mask(target.mask_version(), "BCU2 download")?;
    assert_load_control_path(&run, ExpectedLoadControlPath::Property, "BCU2 download")?;
    assert_bcu2_run_error_window(&run)?;

    // The procedure ended in a restart; everything must have
    // survived the respawn.
    let mut conn = bus.connect_device(dut_ia()).await.map_err(|e| format!("reconnect: {e}"))?;
    let checks = async {
        let state = conn
            .property_read(PropertyAddress::indexed(3, pid::LOAD_STATE_CONTROL).expect("PID fits one octet"), 1, 1)
            .await
            .map_err(|e| format!("application load state: {e}"))?;
        if state.first() != Some(&u8::from(LoadState::Loaded)) {
            return Err(format!("application load state {state:02X?}, expected Loaded"));
        }

        // The RT2 address table at 0116h: length counts the IA
        // slot, then the IA, then the single rewired GA.
        let adt = conn.memory_read(MemorySpace::Standard, 0x0116, 5).await.map_err(|e| format!("ADT read: {e}"))?;
        if adt != [0x02, 0x10, 0x01, 0x19, 0x01] {
            return Err(format!("ADT {adt:02X?}, expected [02 10 01 19 01]"));
        }

        // RunError cleared back to FFh — the application runs.
        let run_error =
            conn.memory_read(MemorySpace::Standard, 0x010D, 1).await.map_err(|e| format!("RunError: {e}"))?;
        if run_error != [0xFF] {
            return Err(format!("RunError {run_error:02X?}, expected FFh"));
        }

        Ok(())
    }
    .await;

    close_quietly(conn).await;
    checks?;

    // The wiring is live: GO3 transmitting must hit the rewired GA.
    let mut events = bus.group_events();
    control.trigger_group_write(3).await.map_err(|e| format!("trigger: {e}"))?;

    let telegram = tokio::time::timeout(Duration::from_secs(2), events.recv())
        .await
        .map_err(|_| "no group telegram after trigger".to_string())?
        .map_err(|e| format!("group events: {e}"))?;
    if telegram.group != rewired_ga || telegram.service != GroupService::Write {
        return Err(format!("unexpected telegram {:?} on {}", telegram.service, telegram.group));
    }

    Ok(())
}

/// The real light-switch product (six objects, ETS parameters) against
/// the BCU2 DUT: the download must carry the product's table page —
/// group object pointers included — into the device, and patch the
/// overridden parameter bytes into the 0200h segment. This is the
/// end-to-end proof of the `Bcu2MemoryLayout` generator path and of
/// the parameter delivery the micro light-switch firmware reads.
fn scenario_bcu2_light_switch_download<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(run_bcu2_light_switch_download(bus, control, Bcu2Target::Mask0020))
}

fn scenario_bcu2_0021_light_switch_download<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(run_bcu2_light_switch_download(bus, control, Bcu2Target::Mask0021))
}

async fn run_bcu2_light_switch_download(bus: &KnxBus, control: &DutControl, target: Bcu2Target) -> Result<(), String> {
    if target == Bcu2Target::Mask0021 {
        reset_secure_fixture(bus, control, &bcu2_stack::SERIAL_NUMBER).await?;
    }

    let mtxml = target.light_switch_mtxml()?;
    let product =
        ProductData::from_mtxml_str(&mtxml).map_err(|e| format!("reading the light-switch product back: {e}"))?;

    let mut project = InstallationConfiguration::new(dut_ia());

    // Button 1's primary object onto a group address.
    project.object_memberships = vec![ObjectMembership::primary(GroupAddress::from_three_level(3, 2, 1), 0)];
    project.max_apdu = Some(target.max_apdu());

    // Two overrides on top of the defaults: debounce 150 ms (4),
    // long press 1000 ms (3). Parameter ids are ordinal in the
    // generated MTXML, so the memory offset — the struct layout,
    // pinned by `DEFAULT_PARAM_BYTES` — is the stable selector:
    // offset 0 is `debounce_time`, offset 1 `long_press_time`.
    let param_id = |offset: u32| {
        product
            .parameters()
            .iter()
            .find(|p| p.offset == offset)
            .map(|p| p.id.clone())
            .ok_or_else(|| format!("the product lacks a parameter at offset {offset}"))
    };
    let parameters = vec![EncodedParameter { id: param_id(0)?, value: vec![4] }, EncodedParameter {
        id: param_id(1)?,
        value: vec![3],
    }];

    let configured = Configured::direct(&product, &project, parameters, ResolvedKeyMaterial::default())?;
    let run = load(
        bus,
        &configured,
        DownloadOptions::APPLICATION,
        Target::Configured,
        DeviceProgrammingState::default(),
        "BCU2 light-switch download",
    )
    .await?;
    run.require_mask(target.mask_version(), "BCU2 light-switch download")?;

    let mut conn = bus.connect_device(dut_ia()).await.map_err(|e| format!("reconnect: {e}"))?;
    let checks = async {
        // The group object table at 0146h (offset 46h in the table
        // page): count, RAM-flags pointer and the six data
        // pointers must be the product's — the download preserves
        // them through the overlay, it cannot synthesize them.
        // Classic A_Memory_Read carries a four-bit count. The APDU-15
        // MV-0020 device therefore needs two requests for this 20-byte table;
        // the APDU-40 secure composition could accept one, but exercising the
        // common BCU2 path keeps the scenario profile-neutral.
        let mut cot =
            conn.memory_read(MemorySpace::Standard, 0x0146, 10).await.map_err(|e| format!("COT read: {e}"))?;
        cot.extend(
            conn.memory_read(MemorySpace::Standard, 0x0150, 10).await.map_err(|e| format!("COT tail read: {e}"))?,
        );

        if cot[0] != 6 || cot[1] != 0xD0 {
            return Err(format!("COT header {:02X?}, expected count 6, RAM flags D0h", &cot[..2]));
        }

        for (i, row) in cot[2..].chunks(3).enumerate() {
            if row[0] != 0xC6 + i as u8 {
                return Err(format!("object {i} data pointer {:02X}, expected {:02X}", row[0], 0xC6 + i as u8));
            }
        }

        // The parameter block at 0200h: the defaults with the two
        // overridden bytes.
        let params =
            conn.memory_read(MemorySpace::Standard, 0x0200, 8).await.map_err(|e| format!("param read: {e}"))?;
        if params != [4, 3, 1, 0, 0, 0, 0, 0] {
            return Err(format!("params {params:02X?}, expected [04 03 01 00 00 00 00 00]"));
        }

        Ok(())
    }
    .await;

    close_quietly(conn).await;

    checks
}

fn scenario_bcu2_unload_all<'a>(
    bus: &'a KnxBus,
    _control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(run_bcu2_unload_all(bus, Bcu2Target::Mask0020))
}

fn scenario_bcu2_0021_unload_all<'a>(
    bus: &'a KnxBus,
    _control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(run_bcu2_unload_all(bus, Bcu2Target::Mask0021))
}

async fn run_bcu2_unload_all(bus: &KnxBus, target: Bcu2Target) -> Result<(), String> {
    let configured = plain_project_fixture(
        loose_fixture_product(&target.product_mtxml()?)?,
        dut_ia(),
        Some(bcu2_stack::SERIAL_NUMBER),
        GroupAddress::from_three_level(3, 1, 1),
        "1.001",
        3,
        target.max_apdu(),
    )?;
    let run = unload(bus, &configured, DownloadOptions::APPLICATION, "BCU2 unload").await?;
    assert_load_control_path(&run, ExpectedLoadControlPath::Property, "BCU2 unload")?;

    let mut conn = bus.connect_device(dut_ia()).await.map_err(|e| format!("reconnect: {e}"))?;
    let result = async {
        for obj in [1u8, 2, 3] {
            let state = conn
                .property_read(
                    PropertyAddress::indexed(obj, pid::LOAD_STATE_CONTROL).expect("PID fits one octet"),
                    1,
                    1,
                )
                .await
                .map_err(|e| format!("load state of object {obj}: {e}"))?;
            if state.first() != Some(&u8::from(LoadState::Unloaded)) {
                return Err(format!("object {obj} load state {state:02X?}, expected Unloaded"));
            }
        }

        // The address table collapsed to the mute length with the
        // IA intact, and the ApplicationID's DevType is zeroed —
        // the device is unconfigured but still commissioned.
        let adt = conn.memory_read(MemorySpace::Standard, 0x0116, 3).await.map_err(|e| format!("ADT read: {e}"))?;
        if adt != [0x01, 0x10, 0x01] {
            return Err(format!("ADT head {adt:02X?}, expected mute length with IA intact"));
        }

        let dev_type =
            conn.memory_read(MemorySpace::Standard, 0x0105, 3).await.map_err(|e| format!("DevType read: {e}"))?;
        if dev_type != [0x00, 0x00, 0x00] {
            return Err(format!("ApplicationID tail {dev_type:02X?}, expected zeroed"));
        }

        Ok(())
    }
    .await;

    close_quietly(conn).await;

    result
}

async fn reset_secure_fixture(bus: &KnxBus, control: &DutControl, serial: &[u8; 6]) -> Result<(), String> {
    // 07h preserves the EITT fixture's Tool Key and Security Mode. A fresh
    // commission needs 02h, followed by assigning the test IA again.
    control.master_reset(2).await.map_err(|e| format!("factory reset: {e}"))?;
    bus.network_management()
        .assign_individual_address(serial, dut_ia(), Duration::from_millis(200), Protection::Plain)
        .await
        .map_err(|e| format!("restore fixture IA after factory reset: {e}"))?;
    Ok(())
}

fn scenario_bcu2_secure_commission<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        const TOOL_KEY: [u8; 16] = [0x22; 16];
        const GROUP_KEY: [u8; 16] = [0x33; 16];
        const SECURITY_IO: InterfaceObjectType = InterfaceObjectType::Security;
        const SECURITY_OCCURRENCE: u16 = 1;

        let rewired_ga = GroupAddress::from_three_level(3, 1, 1);

        reset_secure_fixture(bus, control, &bcu2_stack::SERIAL_NUMBER).await?;
        bus.set_device_security(dut_ia(), SecurityEntry::secure_with_fdsk(SECURE_FDSK, bcu2_stack::SERIAL_NUMBER))
            .await
            .map_err(|e| format!("install FDSK: {e}"))?;

        // First contact authenticates under the FDSK. The confirmation to
        // PID_TOOL_KEY is already protected by TOOL_KEY, which exercises the
        // client's mid-request channel rotation rather than merely changing a
        // keyring between connections.
        let mut first = bus.connect_device(dut_ia()).await.map_err(|e| format!("FDSK sync: {e}"))?;

        let descriptor = first.device_descriptor_read(0).await.map_err(|e| format!("secure descriptor: {e}"))?;
        if descriptor != [0x00, 0x21] {
            close_quietly(first).await;
            return Err(format!("descriptor {descriptor:02X?}, expected mask 0021"));
        }

        first.write_tool_key(TOOL_KEY).await.map_err(|e| format!("tool-key rotation: {e}"))?;
        close_quietly(first).await;

        // The device rate-limits sync responses to one per second. This is a
        // protocol window, not harness slack: the application download opens
        // a fresh secure connection under the newly persisted key.
        tokio::time::sleep(Duration::from_millis(1_100)).await;

        let product = ProductData::from_mtxml_str(&bcu2_light_switch_product::generate_secure_mtxml()?)
            .map_err(|e| format!("reading secure BCU2 light-switch product back: {e}"))?;

        let mut project = InstallationConfiguration::new(dut_ia());
        // The light-switch primary object transmits; its status sibling
        // receives. Link both to the same GA so the bidirectional secure test
        // follows the real product flags instead of relying on the fixture's
        // all-flags-enabled object zero.
        project.object_memberships =
            vec![ObjectMembership::primary(rewired_ga, 0), ObjectMembership::primary(rewired_ga, 1)];
        project.max_apdu = Some(40);
        let param_id = |offset: u32| {
            product
                .parameters()
                .iter()
                .find(|parameter| parameter.offset == offset)
                .map(|parameter| parameter.id.clone())
                .ok_or_else(|| format!("the secure product lacks a parameter at offset {offset}"))
        };
        let parameters = vec![EncodedParameter { id: param_id(0)?, value: vec![4] }, EncodedParameter {
            id: param_id(1)?,
            value: vec![3],
        }];

        let application_security = DownloadSecurityConfig::new(
            vec![(rewired_ga, GROUP_KEY)],
            // The client itself is the secure group sender in the second
            // half of the scenario, so its IA must have a replay-counter row.
            vec![(tester_ia(), 0)],
            vec![
                GroupObjectSecurity { com_object: 0, protection: GroupObjectProtection::AuthenticationConfidentiality },
                GroupObjectSecurity { com_object: 1, protection: GroupObjectProtection::AuthenticationConfidentiality },
            ],
        );

        let configured = Configured::direct(
            &product,
            &project,
            parameters.clone(),
            ResolvedKeyMaterial::default()
                .with_serial_number(bcu2_stack::SERIAL_NUMBER)
                .with_tool_key(TOOL_KEY)
                .with_application_security(application_security.clone()),
        )?;
        let run = load(
            bus,
            &configured,
            DownloadOptions::APPLICATION,
            Target::Configured,
            DeviceProgrammingState::default(),
            "secure BCU2 download",
        )
        .await?;
        run.require_mask(0x0021, "secure BCU2 download")?;

        if !run.secured {
            return Err("secure BCU2 download managed the device in plain".to_string());
        }

        bus.set_group_key(rewired_ga, GROUP_KEY).await.map_err(|e| format!("install group key: {e}"))?;

        // The restart at the end of the download must preserve the Tool Key,
        // the loaded Security IO, its tables and enabled Security Mode.
        let mut conn = bus.connect_device(dut_ia()).await.map_err(|e| format!("post-download sync: {e}"))?;
        let checks = async {
            let load_state = conn
                .property_read(
                    PropertyAddress::Extended {
                        object_type: SECURITY_IO,
                        object_instance: SECURITY_OCCURRENCE,
                        property_id: pid::LOAD_STATE_CONTROL,
                    },
                    1,
                    1,
                )
                .await
                .map_err(|e| format!("Security IO load state: {e}"))?;
            if load_state != [u8::from(LoadState::Loaded)] {
                return Err(format!("Security IO state {load_state:02X?}, expected Loaded"));
            }

            for (property, expected, name) in [
                (pid::security::GROUP_KEY_TABLE, 1u16, "group-key table"),
                (pid::security::SECURITY_INDIVIDUAL_ADDRESS_TABLE, 1u16, "SIAT"),
                (pid::security::GO_SECURITY_FLAGS, 6u16, "GO security flags"),
            ] {
                let count = conn
                    .property_read(
                        PropertyAddress::Extended {
                            object_type: SECURITY_IO,
                            object_instance: SECURITY_OCCURRENCE,
                            property_id: property,
                        },
                        0,
                        1,
                    )
                    .await
                    .map_err(|e| format!("{name} count: {e}"))?;
                if count != expected.to_be_bytes() {
                    return Err(format!("{name} count {count:02X?}, expected {expected}"));
                }
            }

            let mode = conn
                .function_property_state_read(
                    PropertyAddress::Extended {
                        object_type: SECURITY_IO,
                        object_instance: SECURITY_OCCURRENCE,
                        property_id: pid::security::SECURITY_MODE,
                    },
                    &[0, 0],
                )
                .await
                .map_err(|e| format!("Security Mode: {e}"))?;
            if mode.return_code != 0 || mode.data != [0, 1] {
                return Err(format!(
                    "Security Mode response code {:02X}, data {:02X?}; expected enabled",
                    mode.return_code, mode.data
                ));
            }

            // This is the shipping light-switch product rather than the
            // four-object DUT fixture: its RT2 table and parameter block must
            // survive the secure download and restart as well.
            let cot =
                conn.memory_read(MemorySpace::Standard, 0x0146, 20).await.map_err(|e| format!("COT read: {e}"))?;
            if cot[0] != 6 || cot[1] != 0xD0 {
                return Err(format!("COT header {:02X?}, expected six objects at D0h", &cot[..2]));
            }

            let params =
                conn.memory_read(MemorySpace::Standard, 0x0200, 8).await.map_err(|e| format!("parameter read: {e}"))?;
            if params != [4, 3, 1, 0, 0, 0, 0, 0] {
                return Err(format!("parameters {params:02X?}, expected secure light-switch overrides"));
            }

            Ok(())
        }
        .await;
        close_quietly(conn).await;
        checks?;

        // Drive both directions. The secure client write updates the product's
        // status input (GO1); triggering that object back proves the device
        // accepted it and used the commissioned group key and PID 61 level.
        bus.group_write(rewired_ga, &[1], GroupValueEncoding::Short)
            .await
            .map_err(|e| format!("secure group write to DUT: {e}"))?;
        // Group writes are connectionless: `group_write` confirms that the
        // bridge emitted the frame, not that the DUT process has consumed it.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut events = bus.group_events();
        control.trigger_group_write(1).await.map_err(|e| format!("secure group trigger: {e}"))?;

        let telegram = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .map_err(|_| "no secure group telegram after trigger".to_string())?
            .map_err(|e| format!("group events: {e}"))?;
        if telegram.group != rewired_ga
            || telegram.service != GroupService::Write
            || telegram.data != [1]
            || !telegram.secured
        {
            return Err(format!("unexpected post-commission group telegram: {telegram:?}"));
        }

        Ok(())
    })
}

// ============================================================================
// Micro System 7 scenarios
// ============================================================================
//
// The micro-System-7 DUT is the no-async `zweidraehte-microdevice`
// stack behind `conformance-dut-micro-system7` — the same MV-0705
// mask the full-fat System 7 DUT runs. Ordinary project operations use
// the same normalized profile and plan as every other device; only the
// deliberately invalid allocation scenario emits a raw memory-window
// load-control record.

fn scenario_micro_s7_descriptor<'a, const MAX_APDU: u16>(
    bus: &'a KnxBus,
    _control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        let mut conn = bus.connect_device(dut_ia()).await.map_err(|e| format!("connect: {e}"))?;
        let result = async {
            let descriptor = conn.device_descriptor_read(0).await.map_err(|e| format!("descriptor read: {e}"))?;
            if descriptor != [0x07, 0x05] {
                return Err(format!("descriptor {descriptor:02X?}, expected mask 0705"));
            }

            // The System 7 signature reads: the plain (uninverted)
            // OptionReg at 0100h, and sixteen-level authorization with
            // the factory key granting level 0.
            let option_reg =
                conn.memory_read(MemorySpace::Standard, 0x0100, 1).await.map_err(|e| format!("OptionReg: {e}"))?;
            if option_reg != [0x00] {
                return Err(format!("OptionReg {option_reg:02X?}, expected 00h uninverted"));
            }

            let level = conn.authorize(&[0xFF; 4]).await.map_err(|e| format!("authorize: {e}"))?;
            if level != 0 {
                return Err(format!("authorize granted level {level}, expected 0"));
            }

            // 06 Profiles v02.02.01 Annex A.2.2/A.2.3/A.2.6: these
            // objects and identity Properties are mandatory for MV-0705.
            for object in 0..=3 {
                let object_type = conn
                    .property_read(
                        PropertyAddress::indexed(object, pid::OBJECT_TYPE).expect("PID fits one octet"),
                        1,
                        1,
                    )
                    .await
                    .map_err(|e| format!("object {object} type: {e}"))?;
                if object_type != u16::from(object).to_be_bytes() {
                    return Err(format!("object {object} type {object_type:02X?}, expected {object:04X}"));
                }
            }

            for (object, property, expected, name) in [
                (0, pid::SERIAL_NUMBER, &micro_system7_stack::SERIAL_NUMBER[..], "serial number"),
                (0, pid::MANUFACTURER_ID, &[0x00, 0xFA][..], "manufacturer ID"),
                (0, pid::device::HARDWARE_TYPE, &micro_system7_stack::HARDWARE_TYPE[..], "hardware type"),
                (0, pid::device::MAX_APDU_LENGTH, &MAX_APDU.to_be_bytes()[..], "maximum APDU"),
                (3, pid::PROGRAM_VERSION, &[0x00, 0xFA, 0x0B, 0x70, 0x01][..], "program version"),
                (3, pid::PEI_TYPE, &[0x00][..], "application PEI type"),
            ] {
                let actual = conn
                    .property_read(PropertyAddress::indexed(object, property).expect("PID fits one octet"), 1, 1)
                    .await
                    .map_err(|e| format!("{name}: {e}"))?;
                if actual != expected {
                    return Err(format!("{name} {actual:02X?}, expected {expected:02X?}"));
                }
            }

            Ok(())
        }
        .await;

        close_quietly(conn).await;

        result
    })
}

fn scenario_micro_s7_programming_mode_addressing<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        let new_ia = IndividualAddress::new(1, 0, 88);

        control.set_programming_mode(true).await.map_err(|e| format!("prog mode on: {e}"))?;

        let nm = bus.network_management();
        nm.write_individual_address(AddressTarget::ProgrammingMode, new_ia, Protection::Plain)
            .await
            .map_err(|e| format!("IA write: {e}"))?;
        control.set_programming_mode(false).await.map_err(|e| format!("prog mode off: {e}"))?;

        // RT8 keeps the IA at bytes 1–2 of the address table blob
        // (4001h) — connected management at the new address proves the
        // write, a memory read shows where it landed.
        let mut conn = bus.connect_device(new_ia).await.map_err(|e| format!("connect at new IA: {e}"))?;
        let result = async {
            let slot =
                conn.memory_read(MemorySpace::Standard, 0x4001, 2).await.map_err(|e| format!("IA slot read: {e}"))?;
            if slot != new_ia.as_bytes() {
                return Err(format!("IA slot {slot:02X?}, expected {:02X?}", new_ia.as_bytes()));
            }

            Ok(())
        }
        .await;

        close_quietly(conn).await;

        result
    })
}

fn scenario_micro_s7_full_download<'a, const MAX_APDU: u16>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        let rewired_ga = GroupAddress::from_three_level(3, 1, 1);

        let configured = plain_project_fixture(
            loose_fixture_product(&micro_system7_product::generate_mtxml()?)?,
            dut_ia(),
            Some(micro_system7_stack::SERIAL_NUMBER),
            rewired_ga,
            "5.010",
            3,
            MAX_APDU,
        )?;
        let run = load(
            bus,
            &configured,
            DownloadOptions::APPLICATION,
            Target::Serial(micro_system7_stack::SERIAL_NUMBER),
            DeviceProgrammingState::default(),
            "micro System 7 download",
        )
        .await?;
        assert_load_control_path(&run, configured.load_control_path("MV-0705")?, "micro System 7 download")?;

        // The procedure ended in a restart; everything must have
        // survived the respawn.
        let mut conn = bus.connect_device(dut_ia()).await.map_err(|e| format!("reconnect: {e}"))?;
        let checks = async {
            // The three machines the download drove, read through the
            // memory-mapped status bytes; App2 stays untouched.
            let states =
                conn.memory_read(MemorySpace::Standard, 0xB6EA, 4).await.map_err(|e| format!("load states: {e}"))?;
            if states[..3] != [u8::from(LoadState::Loaded); 3] || states[3] != u8::from(LoadState::Unloaded) {
                return Err(format!("load states {states:02X?}, expected [Loaded ×3, Unloaded]"));
            }

            // The RT8 address table at 4000h: length 2 counts the IA
            // and the single rewired GA.
            let adt = conn.memory_read(MemorySpace::Standard, 0x4000, 5).await.map_err(|e| format!("ADT read: {e}"))?;
            if adt != [0x02, 0x10, 0x01, 0x19, 0x01] {
                return Err(format!("ADT {adt:02X?}, expected [02 10 01 19 01]"));
            }

            // Product-visible ASAPs 1..=7 share this physical table with
            // spare slot 0 and the DUT's management-only ASAPs 8..=11.
            assert_micro_system7_cot(&mut conn, "micro System 7 download").await?;

            Ok(())
        }
        .await;

        close_quietly(conn).await;
        checks?;

        // The wiring is live: GO3 transmitting must hit the rewired GA.
        let mut events = bus.group_events();
        control.trigger_group_write(3).await.map_err(|e| format!("trigger: {e}"))?;

        let telegram = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .map_err(|_| "no group telegram after trigger".to_string())?
            .map_err(|e| format!("group events: {e}"))?;
        if telegram.group != rewired_ga || telegram.service != GroupService::Write {
            return Err(format!("unexpected telegram {:?} on {}", telegram.service, telegram.group));
        }

        Ok(())
    })
}

fn scenario_micro_s7_secure_commission<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        const TOOL_KEY: [u8; 16] = [0x44; 16];
        const GROUP_KEY: [u8; 16] = [0x55; 16];
        const SECURITY_IO: InterfaceObjectType = InterfaceObjectType::Security;
        const SECURITY_OCCURRENCE: u16 = 1;

        let group = GroupAddress::from_three_level(3, 1, 1);

        reset_secure_fixture(bus, control, &micro_system7_stack::SERIAL_NUMBER).await?;
        bus.set_device_security(
            dut_ia(),
            SecurityEntry::secure_with_fdsk(SECURE_FDSK, micro_system7_stack::SERIAL_NUMBER),
        )
        .await
        .map_err(|e| format!("install FDSK: {e}"))?;

        let mut first = bus.connect_device(dut_ia()).await.map_err(|e| format!("FDSK sync: {e}"))?;

        let descriptor = first.device_descriptor_read(0).await.map_err(|e| format!("secure descriptor: {e}"))?;
        if descriptor != [0x07, 0x05] {
            close_quietly(first).await;
            return Err(format!("descriptor {descriptor:02X?}, expected mask 0705"));
        }

        let max_apdu = first
            .property_read(PropertyAddress::indexed(0, pid::device::MAX_APDU_LENGTH).expect("PID fits one octet"), 1, 1)
            .await
            .map_err(|e| format!("maximum APDU: {e}"))?;
        if max_apdu != 40u16.to_be_bytes() {
            close_quietly(first).await;
            return Err(format!("secure maximum APDU {max_apdu:02X?}, expected 0028h"));
        }

        first.write_tool_key(TOOL_KEY).await.map_err(|e| format!("tool-key rotation: {e}"))?;

        close_quietly(first).await;

        tokio::time::sleep(Duration::from_millis(1_100)).await;

        let product = ProductData::from_mtxml_str(&micro_system7_product::generate_secure_mtxml()?)
            .map_err(|e| format!("reading secure micro System 7 product back: {e}"))?;

        let mut project = InstallationConfiguration::new(dut_ia());

        // Object 3 is the fixture's byte-sized, fully enabled GO. System 7
        // has a real slot zero, so its GO-security flag is element four.
        project.object_memberships = vec![ObjectMembership::primary(group, 3)];
        project.max_apdu = Some(40);

        let application_security =
            DownloadSecurityConfig::new(vec![(group, GROUP_KEY)], vec![(tester_ia(), 0)], vec![GroupObjectSecurity {
                com_object: 3,
                protection: GroupObjectProtection::AuthenticationConfidentiality,
            }]);

        let configured = Configured::direct(
            &product,
            &project,
            Vec::new(),
            ResolvedKeyMaterial::default()
                .with_serial_number(micro_system7_stack::SERIAL_NUMBER)
                .with_tool_key(TOOL_KEY)
                .with_application_security(application_security.clone()),
        )?;
        let run = load(
            bus,
            &configured,
            DownloadOptions::APPLICATION,
            Target::Configured,
            DeviceProgrammingState::default(),
            "secure micro System 7 download",
        )
        .await?;
        run.require_mask(0x0705, "secure micro System 7 download")?;

        if !run.secured {
            return Err("secure micro System 7 download managed the device in plain".to_string());
        }

        bus.set_group_key(group, GROUP_KEY).await.map_err(|e| format!("install group key: {e}"))?;

        let mut conn = bus.connect_device(dut_ia()).await.map_err(|e| format!("post-download sync: {e}"))?;
        let checks = async {
            let load_state = conn
                .property_read(
                    PropertyAddress::Extended {
                        object_type: SECURITY_IO,
                        object_instance: SECURITY_OCCURRENCE,
                        property_id: pid::LOAD_STATE_CONTROL,
                    },
                    1,
                    1,
                )
                .await
                .map_err(|e| format!("Security IO load state: {e}"))?;
            if load_state != [u8::from(LoadState::Loaded)] {
                return Err(format!("Security IO state {load_state:02X?}, expected Loaded"));
            }

            for (property, expected, name) in [
                (pid::security::GROUP_KEY_TABLE, 1u16, "group-key table"),
                (pid::security::SECURITY_INDIVIDUAL_ADDRESS_TABLE, 1u16, "SIAT"),
                (pid::security::GO_SECURITY_FLAGS, 8u16, "GO security flags"),
            ] {
                let count = conn
                    .property_read(
                        PropertyAddress::Extended {
                            object_type: SECURITY_IO,
                            object_instance: SECURITY_OCCURRENCE,
                            property_id: property,
                        },
                        0,
                        1,
                    )
                    .await
                    .map_err(|e| format!("{name} count: {e}"))?;
                if count != expected.to_be_bytes() {
                    return Err(format!("{name} count {count:02X?}, expected {expected}"));
                }
            }

            let mode = conn
                .function_property_state_read(
                    PropertyAddress::Extended {
                        object_type: SECURITY_IO,
                        object_instance: SECURITY_OCCURRENCE,
                        property_id: pid::security::SECURITY_MODE,
                    },
                    &[0, 0],
                )
                .await
                .map_err(|e| format!("Security Mode: {e}"))?;
            if mode.return_code != 0 || mode.data != [0, 1] {
                return Err(format!(
                    "Security Mode response code {:02X}, data {:02X?}; expected enabled",
                    mode.return_code, mode.data
                ));
            }

            assert_micro_system7_cot(&mut conn, "secure micro System 7 persistence").await?;
            Ok(())
        }
        .await;
        close_quietly(conn).await;
        checks?;

        bus.group_write(group, &[0x5A], GroupValueEncoding::Full)
            .await
            .map_err(|e| format!("secure group write to DUT: {e}"))?;
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut events = bus.group_events();
        control.trigger_group_write(3).await.map_err(|e| format!("secure group trigger: {e}"))?;

        let telegram = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .map_err(|_| "no secure group telegram after trigger".to_string())?
            .map_err(|e| format!("group events: {e}"))?;
        if telegram.group != group
            || telegram.service != GroupService::Write
            || telegram.data != [0x5A]
            || !telegram.secured
        {
            return Err(format!("unexpected post-commission group telegram: {telegram:?}"));
        }

        // Reboot the persisted split, then make the application download a
        // second time. A counter reset or a lost loaded/run state would make
        // the following button telegram disappear or be rejected as a replay.
        control.power_cycle().await.map_err(|e| format!("power cycle before re-download: {e}"))?;
        load(
            bus,
            &configured,
            DownloadOptions::APPLICATION,
            Target::Configured,
            run.state.clone(),
            "secure micro System 7 re-download",
        )
        .await?;

        // Communication-object values are RAM and intentionally do not
        // survive the power cycle. Re-seed the fixture value before asking it
        // to transmit; the persistence assertion is about the tables and
        // replay counter, not volatile application data.
        bus.group_write(group, &[0x5A], GroupValueEncoding::Full)
            .await
            .map_err(|e| format!("secure group write after re-download: {e}"))?;
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut events = bus.group_events();
        control.trigger_group_write(3).await.map_err(|e| format!("post-re-download secure group trigger: {e}"))?;

        let telegram = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .map_err(|_| "no secure group telegram after power cycle and re-download".to_string())?
            .map_err(|e| format!("group events after re-download: {e}"))?;
        if telegram.group != group
            || telegram.service != GroupService::Write
            || telegram.data != [0x5A]
            || !telegram.secured
        {
            return Err(format!("unexpected post-re-download group telegram: {telegram:?}"));
        }

        Ok(())
    })
}

/// Run an ordinary mask-0705 scenario against the secure composition in its
/// uncommissioned state. `full_reset` restores the operator-provisioned AN158
/// image for EITT, so the configuration runner uses the device's local reset
/// path to disable Security Mode and revert to the FDSK first.
fn run_micro_s7_secure_plain<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
    scenario: Scenario,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        reset_secure_fixture(bus, control, &micro_system7_stack::SERIAL_NUMBER).await?;
        scenario(bus, control).await
    })
}

fn scenario_micro_s7_secure_plain_descriptor<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    run_micro_s7_secure_plain(bus, control, scenario_micro_s7_descriptor::<EXTENDED_APDU>)
}

fn scenario_micro_s7_secure_plain_addressing<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    run_micro_s7_secure_plain(bus, control, scenario_micro_s7_programming_mode_addressing)
}

fn scenario_micro_s7_secure_plain_download<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    run_micro_s7_secure_plain(bus, control, scenario_micro_s7_full_download::<EXTENDED_APDU>)
}

fn scenario_micro_s7_secure_plain_unload<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    run_micro_s7_secure_plain(bus, control, scenario_micro_s7_unload_all)
}

fn scenario_micro_s7_secure_plain_oversized<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    run_micro_s7_secure_plain(bus, control, scenario_micro_s7_oversized_segment)
}

fn scenario_micro_s7_unload_all<'a>(
    bus: &'a KnxBus,
    _control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        let configured = plain_project_fixture(
            loose_fixture_product(&micro_system7_product::generate_mtxml()?)?,
            dut_ia(),
            Some(micro_system7_stack::SERIAL_NUMBER),
            GroupAddress::from_three_level(3, 1, 1),
            "5.010",
            3,
            15,
        )?;
        let run = unload(bus, &configured, DownloadOptions::APPLICATION, "micro System 7 unload").await?;
        assert_load_control_path(&run, configured.load_control_path("MV-0705")?, "micro System 7 unload")?;

        let mut conn = bus.connect_device(dut_ia()).await.map_err(|e| format!("reconnect: {e}"))?;
        let result = async {
            let states =
                conn.memory_read(MemorySpace::Standard, 0xB6EA, 4).await.map_err(|e| format!("load states: {e}"))?;
            if states != [u8::from(LoadState::Unloaded); 4] {
                return Err(format!("load states {states:02X?}, expected all Unloaded"));
            }

            // RT8 unload keeps only the IA slot in the length and
            // spares its bytes 1–2.
            let adt = conn.memory_read(MemorySpace::Standard, 0x4000, 3).await.map_err(|e| format!("ADT read: {e}"))?;
            if adt != [0x01, 0x10, 0x01] {
                return Err(format!("ADT head {adt:02X?}, expected IA-only mute length"));
            }

            Ok(())
        }
        .await;

        close_quietly(conn).await;

        result
    })
}

fn scenario_micro_s7_oversized_segment<'a>(
    bus: &'a KnxBus,
    _control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        let mut conn = bus.connect_device(dut_ia()).await.map_err(|e| format!("connect: {e}"))?;
        // The EITT-capable host fixture backs 4000h..7FFFh so its
        // management templates can probe certification memory. Request
        // 20 KiB from 4000h to cross that actual boundary.
        let result = raw_memory_oversized_segment(
            &mut conn,
            AbsSegment::eeprom(0x4000, 0x5000),
            "micro System 7 oversized segment",
        )
        .await;
        close_quietly(conn).await;
        result
    })
}

// ============================================================================
// System B scenarios
// ============================================================================

/// The System B DUT's product layer, generated in-process from the
/// same constants the plain DUT stack is built from.
fn system_b_product() -> Result<ProductData, String> {
    generated_fixture_product(system_b_product::generate_output()?, "System B fixture")
        .map(|fixture| fixture.into_parts().1)
}

fn scenario_system_b_descriptor<'a>(
    bus: &'a KnxBus,
    _control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        let mut conn = bus.connect_device(dut_ia()).await.map_err(|e| format!("connect: {e}"))?;
        let result = conn.device_descriptor_read(0).await;

        close_quietly(conn).await;

        let descriptor = result.map_err(|e| format!("descriptor read: {e}"))?;
        if descriptor != [0x07, 0xB0] {
            return Err(format!("descriptor {descriptor:02X?}, expected mask 07B0"));
        }

        Ok(())
    })
}

/// The System B download: relative allocation over
/// `PID_LOAD_STATE_CONTROL`, bases read back from
/// `PID_TABLE_REFERENCE`, tables written where the *device* put them.
fn scenario_system_b_full_download<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        let rewired_ga = GroupAddress::from_three_level(4, 2, 2);
        let fixture = generated_fixture_product(system_b_product::generate_output()?, "System B fixture")?;

        // Drive it through the public API — the same call a real
        // caller makes — which selects the property path itself.
        let configured = plain_project_fixture(
            fixture,
            dut_ia(),
            Some(systemb_stack::device_info::SERIAL_NUMBER),
            rewired_ga,
            "1.001",
            1,
            254,
        )?;
        let run = load(
            bus,
            &configured,
            DownloadOptions::APPLICATION,
            Target::Serial(systemb_stack::device_info::SERIAL_NUMBER),
            DeviceProgrammingState::default(),
            "System B download",
        )
        .await?;
        run.require_mask(0x07B0, "System B download")?;
        assert_load_control_path(&run, ExpectedLoadControlPath::Property, "System B download")?;
        assert_system_b_relative_image(&configured.offline_build("MV-07B0", run.state.association_entry_size)?)?;

        // The profile advertises a fixed PEI Program object, but the package
        // relation authoritatively declares that this product has no AP2.
        // The device therefore carries one application, and the builder
        // drops the second-application bit of every download.
        if configured.device.applications.len() != 1 {
            return Err(format!(
                "System B AP1-only product normalized {} applications",
                configured.device.applications.len()
            ));
        }

        // Reconnect to the restarted device and check what survived.
        let mut conn = bus.connect_device(dut_ia()).await.map_err(|e| format!("reconnect: {e}"))?;
        let checks = async {
            // Every table machine reports Loaded through the property
            // path it was driven with.
            for obj in [1u8, 2, 3] {
                let state = conn
                    .property_read(
                        PropertyAddress::indexed(obj, pid::LOAD_STATE_CONTROL).expect("PID fits one octet"),
                        1,
                        1,
                    )
                    .await
                    .map_err(|e| format!("load state of object {obj}: {e}"))?;
                if state.first() != Some(&u8::from(LoadState::Loaded)) {
                    return Err(format!("object {obj} load state {state:02X?}, expected Loaded"));
                }
            }

            // Read each table back from the base the *device* chose,
            // which is the whole point of the relative path.
            let read_table = async |conn: &mut DeviceConnection, obj: u8, len: u8| -> Result<Vec<u8>, String> {
                let base = conn
                    .property_read(
                        PropertyAddress::indexed(obj, pid::TABLE_REFERENCE).expect("PID fits one octet"),
                        1,
                        1,
                    )
                    .await
                    .map_err(|e| format!("base of {obj}: {e}"))?;
                let addr = u16::from_be_bytes([base[2], base[3]]);
                conn.memory_read(MemorySpace::Standard, u32::from(addr), len)
                    .await
                    .map_err(|e| format!("read-back of object {obj}: {e}"))
            };

            // Address table: one entry, the rewired group address.
            let adt = read_table(&mut conn, 1, 4).await?;
            if adt != [0x00, 0x01, 0x22, 0x02] {
                return Err(format!("address table {adt:02X?}, expected one entry for 4/2/2"));
            }

            // Association table: TSAP 1 → ASAP 1, both 16-bit.
            let ast = read_table(&mut conn, 2, 6).await?;
            if ast != [0x00, 0x01, 0x00, 0x01, 0x00, 0x01] {
                return Err(format!("association table {ast:02X?}, expected TSAP 1 -> ASAP 1"));
            }

            // Group object table: object 1 must carry transmit-capable
            // flags, or the trigger below cannot produce a telegram.
            let cot = read_table(&mut conn, 3, 4).await?;
            if cot[0..2] != [0x00, 0x04] {
                return Err(format!("group object table count {:02X?}, expected 4 objects", &cot[0..2]));
            }

            if cot[2] & 0x40 == 0 {
                return Err(format!("object 1 flags {:02X} have transmit disabled", cot[2]));
            }

            Ok(())
        }
        .await;

        close_quietly(conn).await;
        checks?;

        // The wiring is live: the DUT transmitting on ASAP 1 hits the
        // group address this download put in its tables.
        let mut events = bus.group_events();
        control.trigger_group_write(1).await.map_err(|e| format!("trigger: {e}"))?;

        let telegram = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .map_err(|_| "no group telegram after trigger".to_string())?
            .map_err(|e| format!("group events: {e}"))?;
        if telegram.group != rewired_ga {
            return Err(format!("telegram on {}, expected the rewired {rewired_ga}", telegram.group));
        }

        Ok(())
    })
}

/// Application unload over the load state machines: the load task unloads
/// every table object over `PID_LOAD_STATE_CONTROL` rather than resetting
/// the application with erase code 07h.
fn scenario_system_b_unload_all<'a>(
    bus: &'a KnxBus,
    _control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        let fixture = generated_fixture_product(system_b_product::generate_output()?, "System B fixture")?;
        let configured = plain_project_fixture(
            fixture,
            dut_ia(),
            Some(systemb_stack::device_info::SERIAL_NUMBER),
            GroupAddress::from_three_level(4, 2, 2),
            "1.001",
            1,
            254,
        )?;
        let run = unload(bus, &configured, DownloadOptions::APPLICATION, "System B unload").await?;
        assert_load_control_path(&run, ExpectedLoadControlPath::Property, "System B unload")?;

        let mut conn = bus.connect_device(dut_ia()).await.map_err(|e| format!("reconnect: {e}"))?;
        let result = async {
            // Every machine reports Unloaded through the same property
            // it was driven with — including 5, which this DUT has.
            for obj in [1u8, 2, 3, 4, 5] {
                let state = conn
                    .property_read(
                        PropertyAddress::indexed(obj, pid::LOAD_STATE_CONTROL).expect("PID fits one octet"),
                        1,
                        1,
                    )
                    .await
                    .map_err(|e| format!("load state of object {obj}: {e}"))?;
                if state.first() != Some(&u8::from(LoadState::Unloaded)) {
                    return Err(format!("object {obj} load state {state:02X?}, expected Unloaded"));
                }
            }

            Ok(())
        }
        .await;

        close_quietly(conn).await;

        result
    })
}

/// The error path of relative allocation: a request the device cannot
/// hold must throw the machine into Error when read back over the raw
/// property path, and Unload must recover it.
fn scenario_system_b_oversized_segment<'a>(
    bus: &'a KnxBus,
    _control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        let mut conn = bus.connect_device(dut_ia()).await.map_err(|e| format!("connect: {e}"))?;
        // A 64 KiB address table into an arena of a few hundred bytes must
        // be refused. This invalid record is intentionally kept outside the
        // executable commissioning-plan surface.
        let result =
            raw_property_oversized_segment(&mut conn, RelSegment::new(0xFFFF), "System B oversized segment").await;
        close_quietly(conn).await;
        result
    })
}

/// Re-commissioning without a factory reset — what a real ETS
/// re-download does. The device is Loaded, `PID_TABLE_REFERENCE` is
/// non-zero, and the Load-all template's own unload steps must tear
/// the old configuration down before the new allocation.
fn scenario_system_b_scoped_downloads<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        let product = system_b_product()?;
        let mut project = InstallationConfiguration::new(dut_ia());
        project.max_apdu = Some(254);

        // Establish installed application identity before either scoped update.
        // Each update changes the group table and proves the live device uses
        // it. The second update starts from a programming state that knows
        // nothing, so the device's own application identity must justify the
        // partial download.
        let mut state = DeviceProgrammingState::default();

        for (options, group, known_state) in [
            (DownloadOptions::APPLICATION, GroupAddress::from_three_level(4, 2, 1), true),
            (DownloadOptions::GROUP_COMMUNICATION, GroupAddress::from_three_level(4, 2, 2), true),
            (DownloadOptions::GROUP_COMMUNICATION, GroupAddress::from_three_level(4, 2, 3), false),
        ] {
            project.object_memberships = vec![ObjectMembership::primary(group, 1)];

            let configured = Configured::direct(&product, &project, Vec::new(), ResolvedKeyMaterial::default())?;

            let start = if known_state { state.clone() } else { DeviceProgrammingState::default() };

            let run =
                load(bus, &configured, options, Target::Configured, start, "System B scoped group download").await?;
            if options != DownloadOptions::APPLICATION && run.full_download_confirmed {
                return Err("System B group download unexpectedly widened to a full download".to_owned());
            }

            state = run.state;

            let mut events = bus.group_events();
            control.trigger_group_write(1).await.map_err(|error| format!("trigger group write: {error}"))?;

            let telegram = tokio::time::timeout(Duration::from_secs(2), events.recv())
                .await
                .map_err(|_| "no group telegram after scoped download".to_owned())?
                .map_err(|error| format!("receive group telegram: {error}"))?;
            if telegram.group != group {
                return Err(format!("scoped download sent on {}, expected {group}", telegram.group));
            }
        }

        Ok(())
    })
}

fn scenario_system_b_redownload<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        let first_ga = GroupAddress::from_three_level(4, 2, 2);
        let second_ga = GroupAddress::from_three_level(5, 3, 3);

        let product = system_b_product()?;

        let mut project = InstallationConfiguration::new(dut_ia());
        project.max_apdu = Some(254);

        // First commissioning, from factory state.
        project.object_memberships = vec![ObjectMembership::primary(first_ga, 1)];

        let first = Configured::direct(&product, &project, Vec::new(), ResolvedKeyMaterial::default())?;
        let first = load(
            bus,
            &first,
            DownloadOptions::APPLICATION,
            Target::Configured,
            DeviceProgrammingState::default(),
            "first System B download",
        )
        .await?;

        // Second download straight onto the configured device.
        project.object_memberships = vec![ObjectMembership::primary(second_ga, 1)];

        let second = Configured::direct(&product, &project, Vec::new(), ResolvedKeyMaterial::default())?;
        load(bus, &second, DownloadOptions::APPLICATION, Target::Configured, first.state, "System B re-download")
            .await?;

        // The old address must be *gone*, not shadowed: exactly one
        // table entry, and it is the new group address.
        let mut conn = bus.connect_device(dut_ia()).await.map_err(|e| format!("reconnect: {e}"))?;
        let checks = async {
            let base = conn
                .property_read(PropertyAddress::indexed(1, pid::TABLE_REFERENCE).expect("PID fits one octet"), 1, 1)
                .await
                .map_err(|e| format!("table reference: {e}"))?;
            let addr = u16::from_be_bytes([base[2], base[3]]);

            let adt = conn
                .memory_read(MemorySpace::Standard, u32::from(addr), 4)
                .await
                .map_err(|e| format!("address table read-back: {e}"))?;
            if adt != [0x00, 0x01, 0x2B, 0x03] {
                return Err(format!("address table {adt:02X?}, expected one entry for 5/3/3"));
            }

            Ok(())
        }
        .await;

        close_quietly(conn).await;
        checks?;

        // And the live proof: the DUT transmitting on ASAP 1 hits the
        // second download's address.
        let mut events = bus.group_events();
        control.trigger_group_write(1).await.map_err(|e| format!("trigger: {e}"))?;

        let telegram = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .map_err(|_| "no group telegram after trigger".to_string())?
            .map_err(|e| format!("group events: {e}"))?;
        if telegram.group != second_ga {
            return Err(format!("telegram on {}, expected the re-downloaded {second_ga}", telegram.group));
        }

        Ok(())
    })
}

// ============================================================================
// Open-medium and KNX/IP network loads
// ============================================================================
//
// The RF and KNX/IP DUTs boot in their factory domain at 15.15.255: RF
// Domain Address 000000000000, or routing multicast address 224.0.23.12.
// The runner's interface stands on the project's domain, so domain-addressed
// frames pass between the two only once the load has written the project's
// domain into the DUT: the address write by serial number (a domain
// broadcast, unless it is secured) and every session after it fail
// otherwise. What reaches the DUT before that is system broadcast: the
// programming-mode serial-number scan, the secure synchronisation, and the
// domain write.

/// The RF line's Domain Address in the scenarios' projects, and the domain
/// of the runner's RF interface.
const RF_PROJECT_DOMAIN: [u8; 6] = [0x00, 0xFA, 0x52, 0x46, 0xAA, 0x01];

/// The KNX Serial Number of the runner's RF interface, which names it in
/// the system broadcasts it sends.
const RF_INTERFACE_SERIAL: [u8; 6] = [0x00, 0xFA, 0x52, 0x46, 0xEE, 0x01];

/// The IP backbone's routing multicast address in the scenarios' projects,
/// and the group of the runner's KNXnet/IP router. Not the default
/// `224.0.23.12`, so the domain write is what moves the DUT onto it.
const IP_PROJECT_MULTICAST: std::net::Ipv4Addr = std::net::Ipv4Addr::new(239, 192, 39, 238);

/// The address of the runner's KNXnet/IP router.
const IP_ROUTER_ADDRESS: std::net::SocketAddrV4 =
    std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(192, 0, 2, 1), 3671);

/// The line a network-load scenario puts its DUT on.
#[derive(Debug, Clone, Copy)]
enum NetworkLine {
    /// An RF line in [`RF_PROJECT_DOMAIN`].
    Rf,
    /// The IP backbone on [`IP_PROJECT_MULTICAST`], with the DUT's IP
    /// configuration managed by the tool.
    Ip,
}

impl NetworkLine {
    /// The line's medium and domain, and the device's medium settings.
    fn project_lines(self) -> (String, &'static str) {
        match self {
            Self::Rf => {
                let domain = RF_PROJECT_DOMAIN.map(|octet| format!("{octet:02X}")).join(":");
                (format!("medium rf\n        domain \"{domain}\""), "")
            }
            Self::Ip => (
                format!("medium ip\n        domain \"{IP_PROJECT_MULTICAST}\"\n        project_installation_id 1.0"),
                "ip_assignment dhcp\n            multicast_ttl 16\n            friendly_name \"Conformance IP DUT\"",
            ),
        }
    }

    /// The DUT's domain property and the value the project gives it.
    fn domain_property(self) -> (InterfaceObjectType, u16, Vec<u8>, &'static str) {
        match self {
            Self::Rf => (
                InterfaceObjectType::RFMedium,
                pid::rf::RF_DOMAIN_ADDRESS,
                RF_PROJECT_DOMAIN.to_vec(),
                "RF Domain Address",
            ),
            Self::Ip => (
                InterfaceObjectType::IPParameter,
                pid::ip::ROUTING_MULTICAST_ADDRESS,
                IP_PROJECT_MULTICAST.octets().to_vec(),
                "routing multicast address",
            ),
        }
    }
}

/// Plan the one-device project around `product`: the DUT at `address` on
/// `line`, with Data Secure management when `tool_key` is given.
fn network_project_fixture(
    output: KnxprodOutput,
    line: NetworkLine,
    address: IndividualAddress,
    serial_number: [u8; 6],
    tool_key: Option<[u8; 16]>,
) -> Result<Configured, String> {
    let context = format!("{line:?} fixture");
    let product = generated_fixture_product(output, &context)?;
    let (medium, device_medium) = line.project_lines();

    let data_secure = if tool_key.is_some() { "\n            data_secure enabled" } else { "" };

    let fixture_package = FIXTURE_PACKAGE_ID;
    let fixture_catalog_item = FIXTURE_CATALOG_ITEM_ID;
    let source = format!(
        r#"area {} conformance {{
    line {} network {{
        {medium}
        device dut {{
            product package:"{fixture_package}"
            catalog_item "{fixture_catalog_item}"
            address {address}
            serial "{}"
            {device_medium}{data_secure}
        }}
    }}
}}
"#,
        address.area(),
        address.line(),
        zweidraehte_project::format_serial(&serial_number),
    );
    let authored = parse_fixture_project(source, &context)?;

    let id = ProjectDeviceId::new("dut").expect("literal is an identifier");
    let products = [(id.clone(), ProjectProduct::new(product))].into_iter().collect();
    let catalogs =
        ProjectMasterData::load_for(&products, None).map_err(|error| format!("loading {context} catalog: {error}"))?;

    let keys = match tool_key {
        Some(tool_key) => FixtureKeySource::secure(tool_key, &[]),
        None => FixtureKeySource::default(),
    };

    let plan = ProjectPlanner::new(&authored, &products)
        .with_keys(&keys)
        .with_master_data(&catalogs)
        .plan(std::slice::from_ref(&id), BatchSelection::Selected, FIXTURE_TASK)
        .map_err(|error| format!("planning {context}: {error}"))?;
    let planned = plan.devices().first().ok_or_else(|| format!("{context} plan is empty"))?;
    Configured::planned(planned)
}

/// The index of the first interface object of `object_type`, found by
/// reading each object's type (PID 1). The RF profiles serve only the
/// standard property services, which address objects by index.
async fn object_index(connection: &mut DeviceConnection, object_type: InterfaceObjectType) -> Result<u8, String> {
    let wanted: u16 = object_type.into();

    // A device has far fewer objects; the first index it rejects ends the
    // list.
    for index in 0..u8::MAX {
        let property = PropertyAddress::indexed(index, pid::OBJECT_TYPE).expect("PID fits one octet");

        let Ok(found) = connection.property_read(property, 1, 1).await else {
            break;
        };

        if found == wanted.to_be_bytes() {
            return Ok(index);
        }
    }

    Err(format!("the device has no {object_type:?} object"))
}

/// Load the fresh DUT on `line`, found by its programming button, and check
/// that it reports `mask`, answers at `address` in the project's domain and
/// holds that domain.
async fn network_load(
    bus: &KnxBus,
    control: &DutControl,
    configured: &Configured,
    line: NetworkLine,
    mask: u16,
    address: IndividualAddress,
    context: &str,
) -> Result<Run, String> {
    control.set_programming_mode(true).await.map_err(|error| format!("{context}: prog mode on: {error}"))?;

    let run = load(
        bus,
        configured,
        DownloadOptions::APPLICATION,
        Target::ProgrammingButton,
        DeviceProgrammingState::default(),
        context,
    )
    .await?;
    run.require_mask(mask, context)?;

    // A secured session needs the device's sequence-number window to pass
    // since the load's last one.
    tokio::time::sleep(Duration::from_millis(1_100)).await;

    let mut connection =
        bus.connect_device(address).await.map_err(|error| format!("{context}: reconnect at {address}: {error}"))?;

    let (object_type, property_id, expected, name) = line.domain_property();

    let domain = match object_index(&mut connection, object_type).await {
        Ok(index) => connection
            .property_read(PropertyAddress::indexed(index, property_id).expect("PID fits one octet"), 1, 1)
            .await
            .map_err(|error| error.to_string()),
        Err(error) => Err(error),
    };

    close_quietly(connection).await;

    let domain = domain.map_err(|error| format!("{context}: reading the {name}: {error}"))?;
    if domain != expected {
        return Err(format!("{context}: {name} {domain:02X?}, expected {expected:02X?}"));
    }

    Ok(run)
}

/// Check that the DUT at `address` runs with its Security Mode on.
async fn require_security_mode(bus: &KnxBus, address: IndividualAddress) -> Result<(), String> {
    tokio::time::sleep(Duration::from_millis(1_100)).await;

    let mut connection = bus.connect_device(address).await.map_err(|error| format!("security mode check: {error}"))?;

    let mode = match object_index(&mut connection, InterfaceObjectType::Security).await {
        Ok(index) => connection
            .function_property_state_read(
                PropertyAddress::indexed(index, pid::security::SECURITY_MODE).expect("PID fits one octet"),
                &[0, 0],
            )
            .await
            .map_err(|error| error.to_string()),
        Err(error) => Err(error),
    };

    close_quietly(connection).await;

    let mode = mode.map_err(|error| format!("reading the Security Mode: {error}"))?;
    if mode.return_code != 0 || mode.data != [0, 1] {
        return Err(format!(
            "Security Mode response code {:02X}, data {:02X?}; expected enabled",
            mode.return_code, mode.data
        ));
    }

    Ok(())
}

fn scenario_rf_network_load<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        let address = IndividualAddress::new(1, 1, 20);
        let configured = network_project_fixture(
            rf_light_switch_product::generate_output()?,
            NetworkLine::Rf,
            address,
            rf_light_switch_stack::SERIAL_NUMBER,
            None,
        )?;

        let run =
            network_load(bus, control, &configured, NetworkLine::Rf, 0x27B0, address, "plain RF network load").await?;
        if run.secured {
            return Err("the plain RF load managed the device securely".to_string());
        }

        Ok(())
    })
}

fn scenario_rf_secure_network_load<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        const TOOL_KEY: [u8; 16] = [0xC2; 16];

        let address = IndividualAddress::new(1, 1, 21);
        let configured = network_project_fixture(
            rf_light_switch_product::generate_secure_output()?,
            NetworkLine::Rf,
            address,
            rf_light_switch_stack::SECURE_SERIAL_NUMBER,
            Some(TOOL_KEY),
        )?;

        let run =
            network_load(bus, control, &configured, NetworkLine::Rf, 0x27B0, address, "secure RF network load").await?;
        if !run.secured {
            return Err("the secure RF load did not authenticate the factory device".to_string());
        }

        require_security_mode(bus, address).await
    })
}

fn scenario_ip_secure_network_load<'a>(
    bus: &'a KnxBus,
    control: &'a DutControl,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + 'a>> {
    Box::pin(async move {
        const TOOL_KEY: [u8; 16] = [0xC3; 16];

        let address = IndividualAddress::new(1, 0, 30);
        let configured = network_project_fixture(
            ip_light_switch_product::generate_output()?,
            NetworkLine::Ip,
            address,
            ip_light_switch_stack::SERIAL_NUMBER,
            Some(TOOL_KEY),
        )?;

        let run =
            network_load(bus, control, &configured, NetworkLine::Ip, 0x57B0, address, "secure KNX/IP network load")
                .await?;
        if !run.secured {
            return Err("the secure KNX/IP load did not authenticate the factory device".to_string());
        }

        require_security_mode(bus, address).await
    })
}
