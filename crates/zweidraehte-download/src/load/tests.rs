use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use zweidraehte_ets_files::MasterData;
use zweidraehte_ets_files::product::ProductData;
use zweidraehte_ets_files::schema::LoadControl;
use zweidraehte_proto::address::IndividualAddress;

use super::*;
use crate::access::{
    AccessResult, ConnectionFacts, CouplerAccess, Credential, DeviceManagement, InterfaceControl, MemorySpace,
    ObjectSelector, PropertyDescription, ToolAccess,
};
use crate::access::{NetworkConfiguration, OpenMediumDomainAddress, ProgrammingModeDevice, ProgrammingModeScan};
use crate::build::{BuildInput, OnlineFacts};
use crate::options::DownloadOptions;
use crate::path::{CommunicationPath, Domain};
use crate::path::{CouplerFeatures, OpenedPath, PathCoupler};
use crate::profile::DeviceAccess;
use crate::profile::ResourceName;
use crate::provider::Device;
use crate::provider::SecurityConfig;
use crate::provider::{EncodedConfiguration, InstallationConfiguration, ResolvedKeyMaterial};
use crate::state::DeviceProgrammingState;
use crate::state::LoadedKey;
use zweidraehte_project::Medium;

// ================================================================================
// The tasks, as the tests call them
// ================================================================================
//
// A test names a task and everything it is given in one call. These spell
// that call out through the link, so that each test still says what it
// loads, into what, and from which state.

/// Target and requested download options.
#[derive(Clone, Copy)]
struct LoadRequest<'a> {
    device: &'a Device,
    master_data: &'a MasterData,
    options: DownloadOptions,
    access_key: Option<u32>,
    local: Domain,
    path: &'a CommunicationPath,
    ip_routing: bool,
    local_address: Option<IndividualAddress>,
}

impl<'a> LoadRequest<'a> {
    /// Device and route shared by all task types.
    fn target(&self) -> TaskRequest<'a> {
        TaskRequest::new(self.device, self.master_data, self.path)
            .with_interface(self.local)
            .with_access_key(self.access_key)
    }
}

/// Target and requested unload options.
#[derive(Clone, Copy)]
struct UnloadRequest<'a> {
    device: &'a Device,
    master_data: &'a MasterData,
    options: DownloadOptions,
    access_key: Option<u32>,
    path: &'a CommunicationPath,
    local: Option<Domain>,
}

/// Construct a test route from `tool` to `device` through the supplied couplers.
fn link_past<'a>(
    target: &'a mut Fake,
    path: &'a CommunicationPath,
    catalog: &'a MasterData,
    device: &'a Device,
    tool: crate::access::Tool,
) -> DeviceLink<'a, Fake> {
    DeviceLink::with_tool(target, TaskRequest::new(device, catalog, path), tool)
}

type CompareRequest<'a> = TaskRequest<'a>;
type InfoRequest<'a> = TaskRequest<'a>;
type ReadRequest<'a> = TaskRequest<'a>;
type ResetRequest<'a> = TaskRequest<'a>;

async fn load_device<D: ToolAccess, N: NetworkConfiguration, C: LoadCallbacks>(
    device: &mut D,
    network: &mut N,
    request: LoadRequest<'_>,
    state: DeviceProgrammingState,
    callbacks: &mut C,
) -> LoadOutcome {
    let load = Load::new(request.options, network, callbacks)
        .over_routing(request.ip_routing)
        .from_address(request.local_address);

    DeviceLink::new(device, request.target()).perform(load, state).await
}

async fn unload_device<D: ToolAccess, N: NetworkConfiguration, C: LoadCallbacks>(
    device: &mut D,
    network: &mut N,
    request: UnloadRequest<'_>,
    state: DeviceProgrammingState,
    callbacks: &mut C,
) -> LoadOutcome {
    let mut target =
        TaskRequest::new(request.device, request.master_data, request.path).with_access_key(request.access_key);
    target.local = request.local;

    DeviceLink::new(device, target).perform(Unload::new(request.options, network, callbacks), state).await
}

async fn compare_device<D: ToolAccess>(
    device: &mut D,
    request: CompareRequest<'_>,
    state: &DeviceProgrammingState,
) -> TaskOutcome<Comparison> {
    DeviceLink::new(device, request).perform(Compare, state.clone()).await
}

async fn device_info<D: ToolAccess>(
    device: &mut D,
    request: InfoRequest<'_>,
    state: &DeviceProgrammingState,
) -> TaskOutcome<DeviceInfo> {
    DeviceLink::new(device, request).perform(Info, state.clone()).await
}

async fn read_device<D: ToolAccess>(
    device: &mut D,
    request: ReadRequest<'_>,
    state: &DeviceProgrammingState,
) -> TaskOutcome<Vec<AdjustedParameter>> {
    DeviceLink::new(device, request).perform(Read, state.clone()).await
}

async fn reset_device<D: ToolAccess>(
    device: &mut D,
    request: ResetRequest<'_>,
    state: &DeviceProgrammingState,
) -> TaskOutcome<()> {
    DeviceLink::new(device, request).perform(Reset, state.clone()).await
}

/// The path of a device on the tool's own segment.
static DIRECT: CommunicationPath = CommunicationPath { couplers: Vec::new() };

/// A BCU 1 mask writing the application segment, with `{features}` and
/// `{resources}` spliced into its configuration data.
const MASTER_DATA: &str = r#"
<KNX xmlns="http://knx.org/xml/project/23">
  <MasterData Id="MD-LOAD" Version="1"><MaskVersions>
    <MaskVersion Id="MV-0012" MaskVersion="18" Name="Load fixture" ManagementModel="Bcu1" MediumTypeRefId="MT-0">
      <HawkConfigurationData>
        <Features>{features}</Features>
        <Resources>{resources}</Resources>
        <Procedures>
          <Procedure ProcedureType="Load" ProcedureSubType="all" Access="remote">
            <LdCtrlConnect />
            <LdCtrlWriteMem Address="256" Size="4" Verify="false" />
            <LdCtrlDisconnect />
          </Procedure>
        </Procedures>
      </HawkConfigurationData>
    </MaskVersion>
  </MaskVersions></MasterData>
</KNX>"#;

/// Manufacturer 00FA's application with one four-byte segment at 100h.
const PRODUCT: &str = r#"
<KNX xmlns="http://knx.org/xml/project/23" CreatedBy="load-test" ToolVersion="1">
  <ManufacturerData><Manufacturer RefId="M-00FA"><ApplicationPrograms>
    <ApplicationProgram Id="M-00FA_A-0001-01-0000" ApplicationNumber="1" ApplicationVersion="1"
      ProgramType="ApplicationProgram" MaskVersion="MV-0012" Name="Load fixture"
      LoadProcedureStyle="DefaultProcedure" PeiType="0" DefaultLanguage="en-US"
      DynamicTableManagement="false" Linkable="false"{secure}>
      <Static><Code>
        <AbsoluteSegment Id="M-00FA_A-0001-01-0000_AS-100" Address="256" Size="4" MemoryType="EEPROM">
          <Data>AQIDBA==</Data>
        </AbsoluteSegment>
      </Code>{options}</Static>
    </ApplicationProgram>
  </ApplicationPrograms></Manufacturer></ManufacturerData>
</KNX>"#;

/// The serial number as a device-object property.
const SERIAL_RESOURCE: &str = r#"<Resource Name="DeviceSerialNumber" Access="remote">
  <Location AddressSpace="SystemProperty" InterfaceObjectRef="0" PropertyID="11" StartAddress="0"/>
  <ResourceType Length="6"/><AccessRights Read="Runtime" Write="None"/></Resource>"#;

/// The device manufacturer as a device-object property.
const MANUFACTURER_RESOURCE: &str = r#"<Resource Name="DeviceManufacturerId" Access="remote">
  <Location AddressSpace="SystemProperty" InterfaceObjectRef="0" PropertyID="12" StartAddress="0"/>
  <ResourceType Length="2"/><AccessRights Read="Runtime" Write="None"/></Resource>"#;

fn catalog(features: &str, resources: &str) -> Arc<MasterData> {
    let xml = MASTER_DATA.replace("{features}", features).replace("{resources}", resources);
    Arc::new(xml.parse().expect("fixture Master Data parses"))
}

fn device(catalog: &Arc<MasterData>) -> Device {
    device_with(catalog, "")
}

/// A fixture document under a KNX/IP mask in place of the BCU 1 one. A
/// device has a KNXnet/IP side by its mask, not by what a project
/// configures of it.
fn as_ip(xml: &str) -> String {
    xml.replace("MV-0012", "MV-5012")
        .replace(r#"MaskVersion="18""#, r#"MaskVersion="20498""#)
        .replace(r#"MediumTypeRefId="MT-0""#, r#"MediumTypeRefId="MT-5""#)
}

/// The fixture Master Data with its mask a KNX/IP device's.
fn ip_catalog(resources: &str) -> Arc<MasterData> {
    let xml = as_ip(MASTER_DATA).replace("{features}", "").replace("{resources}", resources);
    Arc::new(xml.parse().expect("fixture Master Data parses"))
}

/// The descriptor of the fixture mask as a coupler's: a mask of the family
/// 09xxh that no rule knows by its number.
const COUPLER_MASK: u16 = 0x0920;

/// A fixture document under the coupler mask in place of the BCU 1 one.
fn as_coupler(xml: &str) -> String {
    xml.replace("MV-0012", "MV-0920").replace(r#"MaskVersion="18""#, r#"MaskVersion="2336""#)
}

/// The fixture Master Data with its mask a coupler's.
fn coupler_catalog(resources: &str) -> Arc<MasterData> {
    let xml = as_coupler(MASTER_DATA).replace("{features}", "").replace("{resources}", resources);
    Arc::new(xml.parse().expect("fixture Master Data parses"))
}

/// The fixture device as a coupler at a device address, secure-capable
/// where `secure` says so. It has no group filter: only a coupler at a
/// line's address zero filters.
fn coupler_device(catalog: &Arc<MasterData>, secure: bool) -> Device {
    let secure = if secure { r#" IsSecureEnabled="true""# } else { "" };

    let product =
        ProductData::from_mtxml_str(&as_coupler(PRODUCT).replace("{options}", "").replace("{secure}", secure))
            .expect("fixture product parses")
            .bind_master_data(Arc::clone(catalog))
            .expect("fixture document binds");

    Device::new(
        &product,
        InstallationConfiguration::new(IndividualAddress::new(1, 1, 23)),
        &EncodedConfiguration::default(),
        ResolvedKeyMaterial::default(),
    )
    .expect("fixture device normalizes")
}

/// The fixture device with `options` as the program's `Options` element.
fn device_with(catalog: &Arc<MasterData>, options: &str) -> Device {
    let product = ProductData::from_mtxml_str(&PRODUCT.replace("{options}", options).replace("{secure}", ""))
        .expect("fixture product parses")
        .bind_master_data(Arc::clone(catalog))
        .expect("fixture document binds");

    Device::new(
        &product,
        InstallationConfiguration::new(IndividualAddress::new(1, 1, 23)),
        &EncodedConfiguration::default(),
        ResolvedKeyMaterial::default(),
    )
    .expect("fixture device normalizes")
}

/// Analogue input value returned on every channel by the simulated device.
const ADC_SUM: u16 = 1570;

/// A coupler's descriptor and its properties by object index and PID.
type CouplerAnswers = (u16, HashMap<(u16, u16), Vec<u8>>);

/// A device that answers from maps and records each service.
struct Fake {
    descriptor: u16,
    properties: HashMap<(u16, u16), Vec<u8>>,
    /// Array properties by object index and PID, with the width of an element.
    arrays: HashMap<(u16, u16), (usize, Vec<u8>)>,
    /// Which service families are secured, where the device says so.
    secured_families: HashMap<u8, u8>,
    memory: BTreeMap<u32, u8>,
    /// The level each key grants; unknown keys grant level 15.
    keys: HashMap<u32, u8>,
    /// Data Secure: the mode, the key the device answers to, its FDSK and
    /// the credential the next connection uses.
    security_on: bool,
    device_key: Option<[u8; 16]>,
    /// The device holds its key but is behind its sequence number.
    behind: bool,
    fdsk: Option<[u8; 16]>,
    credential: Credential,
    /// Whether the device has no security object to ask the mode of.
    no_security_object: bool,
    /// Simulate an absent device at the target address.
    absent: bool,
    /// Number of upcoming connection attempts that should receive no response.
    unanswered_connections: usize,
    /// Number of upcoming fast-reception commands that should receive no response.
    asleep: usize,
    /// How many more property and memory reads the device answers before
    /// failing them as a lost connection would; `None` answers every read.
    /// Describing a property is no read.
    reads_left: Option<usize>,
    /// Whether the simulated media couplers support RF Multi frame-selection
    /// commands.
    rf_multi_couplers: bool,
    open: bool,
    /// The APDU length a connection to the device reports.
    max_apdu: u16,
    /// The longest APDU the tool's interface sends.
    interface_apdu: u16,
    /// Maximum APDU size that reaches the simulated device. Drop longer frames to
    /// simulate a route with an unreported limit.
    passes: Option<u16>,
    sending: u16,
    /// Whether the device answers no extended memory service.
    no_extended_memory: bool,
    /// Whether the device refuses a master reset.
    refuses_master_reset: bool,
    /// Every wait the task asked for, in milliseconds.
    delays: Vec<u32>,
    /// The individual address the tool's interface sends from.
    interface_address: Option<IndividualAddress>,
    /// Whether the tool can open a connection to the device itself.
    direct: bool,
    /// The couplers that answer, by address: each one's descriptor and
    /// its properties by object index and PID.
    couplers: HashMap<IndividualAddress, CouplerAnswers>,
    /// The tool keys of the couplers that are secured.
    coupler_keys: HashMap<IndividualAddress, [u8; 16]>,
    /// Coupler selected for the current management request.
    asked: Option<IndividualAddress>,
    calls: Vec<String>,
    /// Whether each memory call used the extended service, in order.
    extended: Vec<bool>,
}

impl Fake {
    fn new(descriptor: u16) -> Self {
        Self {
            descriptor,
            properties: HashMap::new(),
            arrays: HashMap::new(),
            secured_families: HashMap::new(),
            memory: BTreeMap::new(),
            keys: HashMap::new(),
            security_on: false,
            device_key: None,
            behind: false,
            fdsk: None,
            credential: Credential::Plain,
            no_security_object: false,
            absent: false,
            unanswered_connections: 0,
            asleep: 0,
            reads_left: None,
            rf_multi_couplers: false,
            open: false,
            max_apdu: 15,
            interface_apdu: 254,
            passes: None,
            sending: 15,
            no_extended_memory: false,
            refuses_master_reset: false,
            delays: Vec::new(),
            interface_address: None,
            direct: false,
            couplers: HashMap::new(),
            coupler_keys: HashMap::new(),
            asked: None,
            calls: Vec::new(),
            extended: Vec::new(),
        }
    }

    /// A coupler at `address` of the fixture's mask with `properties` in
    /// its device object.
    fn with_coupler(mut self, address: IndividualAddress, properties: &[(u16, &[u8])]) -> Self {
        let properties = properties.iter().map(|(pid, value)| ((0, *pid), value.to_vec())).collect();
        self.couplers.insert(address, (0x0012, properties));

        self
    }

    /// Where `object` is, by the object types the device gives.
    fn index_of(&self, object: ObjectSelector) -> Option<u16> {
        match object {
            ObjectSelector::Index(index) => Some(index),
            ObjectSelector::Type { object_type, occurrence: 0 } => {
                let is_it = |value: &[u8]| value == object_type.to_be_bytes();
                let found = self.properties.iter().filter(|((_, pid), value)| *pid == 1 && is_it(value));

                found.map(|((index, _), _)| *index).min()
            }
            _ => None,
        }
    }

    /// Coupler queries and resulting APDU limits observed during the test.
    fn path_calls(&self) -> Vec<&str> {
        self.calls
            .iter()
            .map(String::as_str)
            .filter(|call| call.starts_with("coupler ") || call.starts_with("limit "))
            .collect()
    }
}

fn unavailable(what: String) -> AccessError {
    AccessError::new(AccessErrorKind::ResourceUnavailable, what)
}

impl DeviceManagement for Fake {
    async fn connect(&mut self, _connectionless: bool, credential: &Credential) -> AccessResult<ConnectionFacts> {
        // The credential a connection opens under is recorded before it.
        self.calls.push(match credential {
            Credential::Plain => "credential plain".into(),
            Credential::Secure { key, .. } => format!("credential key {:02x}", key.as_slice()[0]),
        });
        self.calls.push("connect".into());

        if self.absent || self.unanswered_connections > 0 {
            self.unanswered_connections = self.unanswered_connections.saturating_sub(1);

            return Err(AccessError::new(AccessErrorKind::DeviceNotFound, "nothing answers"));
        }

        self.credential = credential.clone();
        self.open = true;
        self.sending = self.max_apdu;

        Ok(ConnectionFacts { descriptor: self.descriptor, max_apdu: self.max_apdu })
    }

    fn limit_apdu(&mut self, max_apdu: u16) -> u16 {
        self.calls.push(format!("limit {max_apdu}"));
        self.sending = max_apdu;

        max_apdu
    }

    async fn disconnect(&mut self) -> AccessResult<()> {
        self.calls.push("disconnect".into());
        self.open = false;

        Ok(())
    }

    async fn keep_fast_reception(&mut self, seconds: u8, credential: &Credential) -> AccessResult<()> {
        self.calls.push(match credential {
            Credential::Plain => format!("fast reception {seconds} plain"),
            Credential::Secure { key, .. } => format!("fast reception {seconds} key {:02x}", key.as_slice()[0]),
        });

        if self.asleep > 0 {
            self.asleep -= 1;

            return Err(AccessError::new(AccessErrorKind::Unanswered, "nothing answers"));
        }

        Ok(())
    }

    fn is_connected(&self) -> bool {
        self.open
    }

    async fn synchronize(&mut self) -> AccessResult<()> {
        // A secured connection synchronises under its key; a device
        // answers only the key it holds.
        if self.credential.is_secure() {
            self.calls.push("synchronize".into());
        }

        if let Credential::Secure { key, .. } = &self.credential
            && self.device_key.as_ref().map(|device| device.as_slice()) != Some(key.as_slice())
        {
            return Err(AccessError::new(AccessErrorKind::NoSecureResponse, "no sync response"));
        }

        if self.credential.is_secure() && self.behind {
            return Err(behind());
        }

        Ok(())
    }

    async fn read_memory(
        &mut self,
        _space: MemorySpace,
        address: u32,
        count: u32,
        extended: bool,
    ) -> AccessResult<Vec<u8>> {
        self.extended.push(extended);
        self.calls.push(format!("read {address:#x} {count}"));

        if let Some(left) = self.reads_left.as_mut() {
            if *left == 0 {
                return Err(AccessError::new(AccessErrorKind::Failed, "connection lost"));
            }
            *left -= 1;
        }

        if extended && self.no_extended_memory {
            return Err(AccessError::new(AccessErrorKind::Failed, "no extended memory service"));
        }

        if self.passes.is_some_and(|passes| self.sending > passes) {
            return Err(AccessError::new(AccessErrorKind::Failed, "no answer"));
        }

        Ok((address..address + count).map(|at| self.memory.get(&at).copied().unwrap_or(0)).collect())
    }

    async fn write_memory(
        &mut self,
        _space: MemorySpace,
        address: u32,
        data: &[u8],
        _verify: bool,
        extended: bool,
    ) -> AccessResult<()> {
        self.extended.push(extended);

        let bytes: String = data.iter().map(|byte| format!("{byte:02x}")).collect();
        self.calls.push(format!("write {address:#x} {bytes}"));

        if extended && self.no_extended_memory {
            return Err(AccessError::new(AccessErrorKind::Failed, "no extended memory service"));
        }

        if self.passes.is_some_and(|passes| self.sending > passes) {
            return Err(AccessError::new(AccessErrorKind::Failed, "no answer"));
        }

        for (offset, byte) in data.iter().enumerate() {
            self.memory.insert(address + offset as u32, *byte);
        }

        Ok(())
    }

    async fn read_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        start: u16,
        count: u16,
        element_size: u16,
    ) -> AccessResult<Vec<u8>> {
        self.calls.push(format!("read {object:?} pid {pid}"));

        if let Some(left) = self.reads_left.as_mut() {
            if *left == 0 {
                return Err(AccessError::new(AccessErrorKind::Failed, "connection lost"));
            }
            *left -= 1;
        }

        let Some(index) = self.index_of(object) else { return Err(unavailable(format!("{object:?}"))) };

        if let Some((width, elements)) = self.arrays.get(&(index, pid)) {
            if start == 0 {
                return Ok(((elements.len() / width) as u16).to_be_bytes().to_vec());
            }

            let first = usize::from(start - 1) * width;
            let elements = elements.get(first..first + usize::from(count) * width);

            return elements.map(<[u8]>::to_vec).ok_or_else(|| unavailable(format!("{count} elements of pid {pid}")));
        }

        let value = self.properties.get(&(index, pid)).cloned().ok_or_else(|| unavailable(format!("pid {pid}")))?;

        // The additional individual addresses are the one array the tests
        // read by element: element 0 is its length.
        if pid == 53 && start == 0 {
            return Ok(((value.len() / usize::from(element_size)) as u16).to_be_bytes().to_vec());
        }

        Ok(value)
    }

    /// Only a secure device's sending sequence number is writable.
    async fn write_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        start: u16,
        _count: u16,
        data: &[u8],
        _verify: bool,
    ) -> AccessResult<()> {
        if object == (ObjectSelector::Type { object_type: 17, occurrence: 0 }) && pid == 59 && data.len() == 6 {
            self.calls.push("sequence".into());

            return Ok(());
        }

        if object == (ObjectSelector::Type { object_type: 11, occurrence: 0 }) {
            self.calls.push(format!("ip pid {pid}[{start}] {:02x}", data[0]));

            return Ok(());
        }

        // The additional individual addresses, programming mode, and the
        // two switches of an RF Multi device, where the device has them.
        if let ObjectSelector::Index(index) = object
            && matches!(pid, 51 | 53 | 54 | 88)
            && let Some(value) = self.properties.get_mut(&(index, pid))
        {
            let bytes: String = data.iter().map(|byte| format!("{byte:02x}")).collect();
            self.calls.push(format!("write {object:?} pid {pid}[{start}] {bytes}"));
            *value = data.to_vec();

            return Ok(());
        }

        // The KNXnet/IP parameter object where its mask does not place it,
        // at the index it was found at.
        if let ObjectSelector::Index(index) = object
            && self.properties.get(&(index, 1)).is_some_and(|kind| kind[..] == [0, 11])
        {
            self.calls.push(format!("ip pid {pid}[{start}] {:02x}", data[0]));

            return Ok(());
        }

        Err(unavailable(format!("pid {pid}")))
    }

    /// A property the device holds is a generic one of its length.
    async fn describe_property(&mut self, object: ObjectSelector, pid: u16) -> AccessResult<PropertyDescription> {
        let Some(index) = self.index_of(object) else { return Err(unavailable(format!("{object:?}"))) };

        if let Some((width, _)) = self.arrays.get(&(index, pid)) {
            return Ok(PropertyDescription {
                property_id: pid,
                pdt: 16 + *width as u8,
                max_elements: 255,
                writable: true,
                read_level: 0,
                write_level: 0,
            });
        }

        let value = self.properties.get(&(index, pid)).ok_or_else(|| unavailable(format!("pid {pid}")))?;

        Ok(PropertyDescription {
            property_id: pid,
            pdt: 16 + value.len() as u8,
            max_elements: 1,
            writable: false,
            read_level: 0,
            write_level: 0,
        })
    }

    async fn control_property(&mut self, _object: ObjectSelector, pid: u16, _data: &[u8]) -> AccessResult<u8> {
        Err(unavailable(format!("pid {pid}")))
    }

    async fn function_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        data: &[u8],
        read: bool,
    ) -> AccessResult<Vec<u8>> {
        // An IP Secure device switches a service family by its PID 94; this
        // one has no tunnelling to switch.
        if object == (ObjectSelector::Type { object_type: 11, occurrence: 0 }) && pid == 94 && !read {
            if data.get(2) == Some(&4) {
                return Err(unavailable("tunnelling".to_string()));
            }

            self.calls.push(format!("ip family {} {}", data[2], if data[3] == 0 { "off" } else { "on" }));

            return Ok(vec![0]);
        }

        if pid == 94 && read {
            let family = data[2];
            let version = self.secured_families.get(&family).ok_or_else(|| unavailable(format!("family {family}")))?;

            return Ok(vec![0, 0, family, *version]);
        }

        if object != (ObjectSelector::Type { object_type: 17, occurrence: 0 }) || pid != 51 {
            return Err(unavailable(format!("pid {pid}")));
        }

        if read {
            self.calls.push("mode?".into());

            if self.no_security_object {
                return Err(unavailable("the security object".to_string()));
            }

            return Ok(vec![0, 0, u8::from(self.security_on)]);
        }

        self.security_on = data.get(2) == Some(&1);
        self.calls.push(format!("mode {}", if self.security_on { "on" } else { "off" }));

        Ok(vec![0])
    }

    async fn restart(&mut self) -> AccessResult<()> {
        self.calls.push("restart".into());
        Ok(())
    }

    async fn master_reset(&mut self, erase_code: u8, _channel: u8) -> AccessResult<u16> {
        self.calls.push(format!("master reset {erase_code}"));

        if self.refuses_master_reset {
            return Err(AccessError::new(AccessErrorKind::Failed, "the device refuses the reset"));
        }

        // A factory reset (erase code 2, or 7 keeping the address) returns
        // the device to its FDSK; a confirmed restart (1) keeps its key.
        if matches!(erase_code, 2 | 7) {
            self.device_key = self.fdsk;
        }

        Ok(0)
    }

    async fn write_tool_key(&mut self, key: [u8; 16]) -> AccessResult<()> {
        self.calls.push(format!("tool key {:02x}", key[0]));
        self.device_key = Some(key);

        Ok(())
    }

    async fn authorize(&mut self, key: u32) -> AccessResult<u8> {
        self.calls.push(format!("authorize {key:08x}"));
        Ok(self.keys.get(&key).copied().unwrap_or(15))
    }

    async fn write_key(&mut self, level: u8, key: u32) -> AccessResult<u8> {
        self.calls.push(format!("key {level} {key:08x}"));
        Ok(level)
    }

    async fn read_adc(&mut self, channel: u8, count: u8) -> AccessResult<u16> {
        self.calls.push(format!("adc {channel} {count}"));
        Ok(ADC_SUM)
    }

    async fn delay(&mut self, milliseconds: u32) {
        self.delays.push(milliseconds);
    }

    async fn switch_to_direct(&mut self, serial: [u8; 6], credential: &Credential) -> bool {
        self.calls.push(format!("direct {serial:02x?} {}", if credential.is_secure() { "secure" } else { "plain" }));
        self.direct
    }
}

impl InterfaceControl for Fake {
    fn interface_apdu(&self) -> u16 {
        self.interface_apdu
    }

    fn interface_address(&self) -> Option<IndividualAddress> {
        self.interface_address
    }
}

impl CouplerAccess for Fake {
    async fn set_rf_coupler_frames(
        &mut self,
        coupler: IndividualAddress,
        unicast: Option<crate::access::RfFrames>,
        broadcast: Option<crate::access::RfFrames>,
    ) -> AccessResult<()> {
        self.calls.push(format!("coupler {coupler} frames {unicast:?} {broadcast:?}"));

        match self.rf_multi_couplers {
            true => Ok(()),
            false => Err(unavailable("no such control".into())),
        }
    }

    async fn connect_coupler(
        &mut self,
        coupler: IndividualAddress,
        credential: &Credential,
    ) -> AccessResult<ConnectionFacts> {
        let under = if credential.is_secure() { " under its key" } else { "" };
        self.calls.push(format!("coupler {coupler} connect{under}"));
        let (descriptor, _) = self
            .couplers
            .get(&coupler)
            .ok_or_else(|| AccessError::new(AccessErrorKind::Failed, format!("{coupler} does not answer")))?;

        self.asked = Some(coupler);

        // A secured coupler states its mask only to who holds its key.
        let withheld = match self.coupler_keys.get(&coupler) {
            Some(key) => *credential != Credential::secure(*key, None),
            None => false,
        };
        let descriptor = if withheld { crate::profile::LOCKED_MASK_VERSION } else { *descriptor };

        Ok(ConnectionFacts { descriptor, max_apdu: 15 })
    }

    async fn read_coupler_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        _start: u16,
        _count: u16,
        _element_size: u16,
    ) -> AccessResult<Vec<u8>> {
        let coupler = self.asked.expect("a coupler is asked only once it is connected");
        self.calls.push(format!("coupler {coupler} read {pid}"));

        let ObjectSelector::Index(index) = object else { return Err(unavailable(format!("{object:?}"))) };

        self.couplers[&coupler].1.get(&(index, pid)).cloned().ok_or_else(|| unavailable(format!("pid {pid}")))
    }

    async fn describe_coupler_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
    ) -> AccessResult<PropertyDescription> {
        let coupler = self.asked.expect("a coupler is asked only once it is connected");

        let ObjectSelector::Index(index) = object else { return Err(unavailable(format!("{object:?}"))) };

        let value = self.couplers[&coupler].1.get(&(index, pid)).ok_or_else(|| unavailable(format!("pid {pid}")))?;

        Ok(PropertyDescription {
            property_id: pid,
            pdt: 16 + value.len() as u8,
            max_elements: 1,
            writable: false,
            read_level: 0,
            write_level: 0,
        })
    }

    async fn disconnect_coupler(&mut self) -> AccessResult<()> {
        let coupler = self.asked.take().expect("only a connected coupler is disconnected");
        self.calls.push(format!("coupler {coupler} disconnect"));

        Ok(())
    }
}

/// Callbacks that hand out one access key.
struct Key(Option<u32>);

impl LoadCallbacks for Key {
    async fn access_key(&mut self, _level: u8) -> Option<u32> {
        self.0
    }

    async fn confirm_full_download(&mut self) -> bool {
        false
    }

    async fn confirm_replacement(&mut self, _previous: [u8; 6], _current: [u8; 6]) -> Replacement {
        Replacement::Declined
    }

    async fn confirm_unexpected_key(&mut self) -> bool {
        false
    }

    async fn unload_conflicting_device(&mut self, _address: IndividualAddress) -> bool {
        false
    }
}

/// Callbacks that answer whether a full download may run.
struct Confirm(bool);

impl LoadCallbacks for Confirm {
    async fn access_key(&mut self, _level: u8) -> Option<u32> {
        None
    }

    async fn confirm_full_download(&mut self) -> bool {
        self.0
    }

    async fn confirm_replacement(&mut self, _previous: [u8; 6], _current: [u8; 6]) -> Replacement {
        Replacement::Declined
    }

    async fn confirm_unexpected_key(&mut self) -> bool {
        false
    }

    async fn unload_conflicting_device(&mut self, _address: IndividualAddress) -> bool {
        false
    }
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    fn noop(_: *const ()) {}
    fn clone(data: *const ()) -> RawWaker {
        RawWaker::new(data, &VTABLE)
    }
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);

    // SAFETY: the vtable's functions ignore their data pointer.
    let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
    let mut context = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);

    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
    }
}

fn load(catalog: &Arc<MasterData>, target: &mut Fake, callbacks: &mut impl LoadCallbacks) -> LoadOutcome {
    let configured = device(catalog);
    let request = LoadRequest {
        device: &configured,
        master_data: catalog,
        options: DownloadOptions::APPLICATION,
        access_key: None,
        local: Domain::new(Medium::Tp1, None),
        path: &DIRECT,
        ip_routing: false,
        local_address: None,
    };
    block_on(load_device(target, &mut NoNetwork, request, DeviceProgrammingState::default(), callbacks))
}

#[test]
fn a_plain_download_runs_on_the_identifying_connection_and_records_the_device() {
    let catalog = catalog("", SERIAL_RESOURCE);
    let mut target = Fake::new(0x0012);
    target.properties.insert((0, 11), vec![0, 0xFA, 0, 0, 0, 23]);

    let outcome = load(&catalog, &mut target, &mut NoCallbacks);

    outcome.result.expect("the download completes");

    // One connection: the procedure's connect reuses the one the load opened.
    assert_eq!(target.calls, [
        "credential plain",
        "connect",
        "read Index(0) pid 11",
        "write 0x100 01020304",
        "disconnect"
    ]);
    assert_eq!(outcome.state, DeviceProgrammingState {
        individual_address_loaded: true,
        medium_config_loaded: true,
        application_program_loaded: true,
        parameters_loaded: true,
        communication_part_loaded: true,
        serial_number: Some([0, 0xFA, 0, 0, 0, 23]),
        used_max_apdu: Some(15),
        loaded_key: LoadedKey::Unknown,
        association_entry_size: None,
        last_valid_sequence: None,
        // The fixture mask keeps no download stamp.
        differential: None,
    });
}

/// The routing APDU length as a property of the device object, so the
/// fixture needs no router object to locate.
const ROUTING_LENGTH_RESOURCE: &str = r#"<Resource Name="MaxRoutingApduLength" Access="remote">
  <Location AddressSpace="SystemProperty" InterfaceObjectRef="0" PropertyID="58" StartAddress="0"/>
  <ResourceType Length="2"/><AccessRights Read="Runtime" Write="None"/></Resource>"#;

/// Load the fixture device behind `couplers`, tool side first, with
/// `ceiling` as its project's APDU ceiling.
fn load_behind(target: &mut Fake, couplers: &[IndividualAddress], ceiling: Option<u16>) -> LoadOutcome {
    let path = CommunicationPath {
        couplers: couplers.iter().map(|address| path_coupler(*address, Medium::Tp1, Medium::Tp1, true)).collect(),
    };
    load_past(target, &path, ceiling)
}

/// Load the fixture device at the end of `path`.
fn load_past(target: &mut Fake, path: &CommunicationPath, ceiling: Option<u16>) -> LoadOutcome {
    let catalog = catalog("", ROUTING_LENGTH_RESOURCE);
    let mut configured = device(&catalog);
    configured.max_apdu = ceiling;

    let request = LoadRequest {
        device: &configured,
        master_data: &catalog,
        options: DownloadOptions::APPLICATION,
        access_key: None,
        local: Domain::new(Medium::Tp1, None),
        path,
        ip_routing: false,
        local_address: None,
    };
    block_on(load_device(target, &mut NoNetwork, request, DeviceProgrammingState::default(), &mut NoCallbacks))
}

const LINE_COUPLER: IndividualAddress = IndividualAddress::new(1, 2, 0);
const SEGMENT_COUPLER: IndividualAddress = IndividualAddress::new(1, 1, 100);

#[test]
fn a_coupler_is_asked_once_and_for_all_not_once_a_task() {
    let couplers = || {
        Fake::new(0x0012)
            .with_coupler(LINE_COUPLER, &[(58, &[0, 100])])
            .with_coupler(SEGMENT_COUPLER, &[(58, &[0, 60])])
    };
    let path = |known: [Option<u16>; 2]| CommunicationPath {
        couplers: [LINE_COUPLER, SEGMENT_COUPLER]
            .into_iter()
            .zip(known)
            .map(|(address, routing_apdu)| PathCoupler {
                routing_apdu,
                ..path_coupler(address, Medium::Tp1, Medium::Tp1, true)
            })
            .collect(),
    };

    // A first task asks both and says what each reported.
    let mut target = couplers();
    target.max_apdu = 200;

    let outcome = load_past(&mut target, &path([None, None]), None);
    outcome.result.expect("the download completes");

    assert_eq!(outcome.coupler_lengths, [(LINE_COUPLER, 100), (SEGMENT_COUPLER, 60)]);

    // Handed that, the next task asks neither, is bounded as the first
    // was, and has nothing new to report.
    let mut target = couplers();
    target.max_apdu = 200;

    let outcome = load_past(&mut target, &path([Some(100), Some(60)]), None);

    assert_eq!(target.path_calls(), ["limit 60"]);
    assert_eq!(outcome.state.used_max_apdu, Some(60));
    assert!(outcome.coupler_lengths.is_empty());

    // One known coupler that already passes only standard frames spares
    // asking the unknown one behind it, as it did within one task.
    let mut target = couplers();
    target.max_apdu = 200;

    let outcome = load_past(&mut target, &path([None, Some(15)]), None);

    assert_eq!(target.path_calls(), ["limit 15"]);
    assert!(outcome.coupler_lengths.is_empty());

    // A length no frame can have is no knowledge: the coupler is asked.
    let mut target = couplers();
    target.max_apdu = 200;

    let outcome = load_past(&mut target, &path([Some(0), Some(60)]), None);
    assert_eq!(outcome.coupler_lengths, [(LINE_COUPLER, 100)]);

    // A coupler that cannot be reached, or is reached and fails to answer,
    // bounds this task as before and is not reported: the next task asks
    // it again.
    let mut target = Fake::new(0x0012).with_coupler(SEGMENT_COUPLER, &[(58, &[0, 60])]);
    target.max_apdu = 200;

    let outcome = load_past(&mut target, &path([None, None]), None);
    assert_eq!(outcome.coupler_lengths, [(SEGMENT_COUPLER, 60)]);
}

#[test]
fn a_secured_coupler_is_asked_under_its_tool_key() {
    const KEY: [u8; 16] = [0x5A; 16];

    // The coupler passes 100 octets on and takes 55 itself. It answers the
    // property reads either way, but states its mask only under its key.
    let coupler = || {
        let mut target = Fake::new(0x0012).with_coupler(LINE_COUPLER, &[(58, &[0, 100]), (56, &[0, 55])]);
        target.coupler_keys.insert(LINE_COUPLER, KEY);
        target.max_apdu = 200;
        target
    };
    let path = |tool_key| CommunicationPath {
        couplers: vec![PathCoupler { tool_key, ..path_coupler(LINE_COUPLER, Medium::Tp1, Medium::Tp1, true) }],
    };

    let mut target = coupler();
    let outcome = load_past(&mut target, &path(Some(KEY)), None);
    outcome.result.expect("the download completes");

    assert_eq!(target.path_calls()[0], "coupler 1.2.0 connect under its key");
    assert_eq!(outcome.coupler_lengths, [(LINE_COUPLER, 100)]);

    // A project without the key, or with another one, does not learn the
    // mask. The coupler's own length is then what bounds the connection, not
    // the length of a standard frame.
    for tool_key in [None, Some([0x11; 16])] {
        let mut target = coupler();
        let outcome = load_past(&mut target, &path(tool_key), None);
        outcome.result.expect("the download completes");

        assert_eq!(outcome.coupler_lengths, [(LINE_COUPLER, 55)]);
        assert_eq!(outcome.state.used_max_apdu, Some(55));
    }
}

/// Load the fixture device behind one coupler of another mask, whose
/// Master Data names the routing length as a property of the device
/// object and whose device object holds `properties`. Returns what the
/// task asked of the coupler and bounded itself by, and the length it
/// reports for the coupler.
fn load_behind_coupler_of_mask(mask_id: &str, mask_number: u16, properties: &[(u16, &[u8])]) -> (Vec<String>, u16) {
    let coupler_mask = format!(
        r#"<MaskVersion Id="{mask_id}" MaskVersion="{mask_number}" Name="Coupler" ManagementModel="Bcu1" MediumTypeRefId="MT-0">
          <HawkConfigurationData><Resources>{ROUTING_LENGTH_RESOURCE}</Resources></HawkConfigurationData>
        </MaskVersion></MaskVersions>"#
    );
    let xml = MASTER_DATA
        .replace("{features}", "")
        .replace("{resources}", ROUTING_LENGTH_RESOURCE)
        .replace("</MaskVersions>", &coupler_mask);
    let catalog: Arc<MasterData> = Arc::new(xml.parse().expect("fixture Master Data parses"));
    let configured = device(&catalog);

    let mut target = Fake::new(0x0012);
    let properties = properties.iter().map(|(pid, value)| ((0, *pid), value.to_vec())).collect();
    target.couplers.insert(LINE_COUPLER, (mask_number, properties));
    target.max_apdu = 200;

    let path = CommunicationPath { couplers: vec![path_coupler(LINE_COUPLER, Medium::Tp1, Medium::Tp1, true)] };
    let request = LoadRequest {
        device: &configured,
        master_data: &catalog,
        options: DownloadOptions::APPLICATION,
        access_key: None,
        local: Domain::new(Medium::Tp1, None),
        path: &path,
        ip_routing: false,
        local_address: None,
    };
    let outcome = block_on(load_device(
        &mut target,
        &mut NoNetwork,
        request,
        DeviceProgrammingState::default(),
        &mut NoCallbacks,
    ));
    outcome.result.expect("the download completes");

    let calls = target.path_calls().iter().map(|call| call.trim_start_matches("coupler 1.2.0 ").to_owned()).collect();
    let [(coupler, length)] = outcome.coupler_lengths[..] else { panic!("one coupler is reported") };
    assert_eq!(coupler, LINE_COUPLER);

    (calls, length)
}

#[test]
fn a_coupler_without_interface_objects_is_not_asked_what_it_passes() {
    // A coupler of firmware 1.1 on the way. Its Master Data here even names
    // a routing length, and the device would answer 100. It passes
    // standard frames, and no property is read to learn that.
    let (calls, length) = load_behind_coupler_of_mask("MV-0911", 0x0911, &[(58, &[0, 100])]);

    assert_eq!(calls, ["connect", "disconnect", "limit 15"]);
    assert_eq!(length, 15);
}

#[test]
fn a_coupler_known_to_overstate_what_it_passes_is_taken_at_what_it_passes() {
    // Coupler 1.2 of manufacturer 0002h reports 255 octets and passes 56.
    // A coupler that reports 255 is asked who made it for that reason.
    let (calls, length) = load_behind_coupler_of_mask("MV-0912", 0x0912, &[(58, &[0, 255]), (12, &[0, 2])]);
    assert_eq!(calls, ["connect", "read 58", "read 12", "disconnect", "limit 56"]);
    assert_eq!(length, 56);

    // One of another manufacturer is taken at its word, and 255 octets is
    // a length no frame has.
    let (calls, length) = load_behind_coupler_of_mask("MV-0912", 0x0912, &[(58, &[0, 255]), (12, &[0, 1])]);
    assert_eq!(calls, ["connect", "read 58", "read 12", "disconnect", "limit 15"]);
    assert_eq!(length, 15);

    // Any other length is the coupler's own, and nobody asks who made it.
    let (calls, length) = load_behind_coupler_of_mask("MV-0912", 0x0912, &[(58, &[0, 100]), (12, &[0, 2])]);
    assert_eq!(calls, ["connect", "read 58", "disconnect", "limit 100"]);
    assert_eq!(length, 100);

    // Nor is a coupler of another mask asked.
    let (calls, length) = load_behind_coupler_of_mask("MV-091A", 0x091A, &[(58, &[0, 255]), (12, &[0, 2])]);
    assert_eq!(calls, ["connect", "read 58", "disconnect", "limit 15"]);
    assert_eq!(length, 15);
}

/// Build the fixture under another mask and management model. `product`
/// edits the fixture's product document, whose mask is already the given
/// one, before it is parsed.
fn build_under_mask(
    mask_id: &str,
    mask_number: u16,
    model: &str,
    options: DownloadOptions,
    product: impl Fn(String) -> String,
) -> crate::Build {
    build_under_mask_of(mask_id, mask_number, model, options, |master| master, product)
}

/// [`build_under_mask`] with `master` editing the fixture's Master Data
/// as well.
fn build_under_mask_of(
    mask_id: &str,
    mask_number: u16,
    model: &str,
    options: DownloadOptions,
    master: impl Fn(String) -> String,
    product: impl Fn(String) -> String,
) -> crate::Build {
    let of_mask = |xml: &str| {
        xml.replace("MV-0012", mask_id)
            .replace(r#"MaskVersion="18""#, &format!(r#"MaskVersion="{mask_number}""#))
            .replace(r#"ManagementModel="Bcu1""#, &format!(r#"ManagementModel="{model}""#))
    };

    let xml = master(of_mask(MASTER_DATA)).replace("{features}", "").replace("{resources}", "");
    let catalog: Arc<MasterData> = Arc::new(xml.parse().expect("fixture Master Data parses"));

    let document = product(of_mask(PRODUCT)).replace("{options}", "").replace("{secure}", "");
    let product = ProductData::from_mtxml_str(&document)
        .expect("fixture product parses")
        .bind_master_data(Arc::clone(&catalog))
        .expect("fixture document binds");
    let device = Device::new(
        &product,
        InstallationConfiguration::new(IndividualAddress::new(1, 1, 23)),
        &EncodedConfiguration::default(),
        ResolvedKeyMaterial::default(),
    )
    .expect("fixture device normalizes");
    let profile = crate::build::device_profile(&catalog, mask_id, &device).expect("the fixture mask resolves");

    crate::build(&BuildInput {
        device: &device,
        profile: &profile,
        options,
        access: DeviceAccess::Remote,
        online: &OnlineFacts::default(),
    })
    .expect("the fixture builds")
}

/// The program segment a full download builds for the fixture under
/// another mask: 32 octets of AAh from `address` on, as the image holds
/// them, and which of them are valid.
fn segment_under_mask(mask_id: &str, mask_number: u16, model: &str, address: u32) -> (Vec<u8>, Vec<u8>) {
    // A System 7 program is refused without an association table to
    // build its group communication in.
    let tables = match model {
        "BimM112" => r#"<AssociationTable CodeSegment="M-00FA_A-0001-01-0000_AS-100" Offset="24" MaxEntries="1" />"#,
        _ => "",
    };

    let built = build_under_mask(mask_id, mask_number, model, DownloadOptions::APPLICATION, |product| {
        product
            .replace(r#"Address="256" Size="4""#, &format!(r#"Address="{address}" Size="32""#))
            .replace("AQIDBA==", "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=")
            .replace("{options}", tables)
    });

    let image = built.image.expect("a full download builds an image");
    let segment =
        image.covering(crate::ResourceLocation::standard_memory(address), 32).expect("the image holds the segment");

    (segment.data().to_vec(), segment.mask().expect("a built segment says what is valid").to_vec())
}

/// The records of the procedure a download with `options` builds for the
/// fixture under another mask, where the product brings `controls` as its
/// own load procedure.
fn procedure_under_mask(
    mask_id: &str,
    mask_number: u16,
    model: &str,
    options: DownloadOptions,
    controls: &str,
) -> Vec<String> {
    let procedure = format!("<LoadProcedures><LoadProcedure>{controls}</LoadProcedure></LoadProcedures>");

    let built = build_under_mask(mask_id, mask_number, model, options, |product| {
        product.replace("DefaultProcedure", "ProductProcedure").replace("{options}", &procedure)
    });

    // Each record by what it addresses: an object or load state machine,
    // and a property where it has one.
    let brief = |record: &LoadControl| match record {
        LoadControl::LdCtrlWriteProp(write) => format!("write {}/{}", write.obj_idx.unwrap_or(255), write.prop_id),
        LoadControl::LdCtrlCompareProp(compare) => {
            format!("compare {}/{}", compare.obj_idx.unwrap_or(255), compare.prop_id)
        }
        LoadControl::LdCtrlLoadImageProp(load) => format!("image {}/{}", load.obj_idx.unwrap_or(255), load.prop_id),
        LoadControl::LdCtrlLoadCompleted(load) => format!("completed {}", load.lsm_idx.unwrap_or(255)),
        LoadControl::LdCtrlUnload(unload) => format!("unload {}", unload.lsm_idx.unwrap_or(255)),
        other => format!("{other:?}").split('(').next().unwrap_or_default().to_owned(),
    };

    built
        .procedure
        .expect("the product brings a procedure")
        .controls()
        .iter()
        .filter_map(|control| control.as_record())
        .map(brief)
        .collect()
}

#[test]
fn a_parameter_download_leaves_out_the_object_of_a_second_program_the_device_lacks() {
    // A System B device has object 5 for a second application program.
    // The fixture has none.
    let controls = r#"<LdCtrlConnect />
        <LdCtrlUnload LsmIdx="5" />
        <LdCtrlWriteProp ObjIdx="4" PropId="200" InlineData="01" Verify="false" />
        <LdCtrlWriteProp ObjIdx="5" PropId="200" InlineData="01" Verify="false" />
        <LdCtrlCompareProp ObjIdx="5" PropId="201" InlineData="01" />
        <LdCtrlLoadCompleted LsmIdx="5" />
        <LdCtrlDisconnect />"#;
    let whole =
        ["LdCtrlConnect", "unload 5", "write 4/200", "write 5/200", "compare 5/201", "completed 5", "LdCtrlDisconnect"];
    let without = ["LdCtrlConnect", "write 4/200", "LdCtrlDisconnect"];

    for (mask_id, number, model, options, left_out) in [
        ("MV-07B0", 0x07B0, "SystemB", DownloadOptions::PARAMETERS, true),
        ("MV-57B0", 0x57B0, "SystemB", DownloadOptions::PARAMETERS, true),
        // Only a download of the parameters alone leaves them out.
        ("MV-07B0", 0x07B0, "SystemB", DownloadOptions::APPLICATION, false),
        ("MV-07B0", 0x07B0, "SystemB", DownloadOptions::GROUP_COMMUNICATION, false),
        // Other families have no such object, nor has a coupler that is
        // managed like a System B device.
        ("MV-2920", 0x2920, "SystemB", DownloadOptions::PARAMETERS, false),
        ("MV-0705", 0x0705, "BimM112", DownloadOptions::PARAMETERS, false),
        ("MV-0012", 0x0012, "Bcu1", DownloadOptions::PARAMETERS, false),
    ] {
        let procedure = procedure_under_mask(mask_id, number, model, options, controls);

        assert_eq!(procedure, if left_out { &without[..] } else { &whole[..] }, "{mask_id} {options:?}");
    }
}

#[test]
fn a_legacy_comparison_of_the_application_identifier_names_its_property_and_object() {
    // Three comparisons of property 12: of objects 3 and 4 under the mask
    // that marks the legacy form, and of object 3 under another mask.
    let controls = r#"<LdCtrlConnect />
        <LdCtrlCompareProp ObjIdx="3" PropId="12" InlineData="0000000000" Mask="0000FFFF00" />
        <LdCtrlCompareProp ObjIdx="4" PropId="12" InlineData="0000000000" Mask="0000FFFF00" />
        <LdCtrlCompareProp ObjIdx="3" PropId="12" InlineData="0000000000" Mask="FFFFFFFFFF" />
        <LdCtrlDisconnect />"#;

    for (mask_id, number, model, first) in [
        // The legacy form means property 13 on every family. On System B
        // its object 3 means the application object, which is object 4.
        ("MV-07B0", 0x07B0, "SystemB", "compare 4/13"),
        ("MV-57B0", 0x57B0, "SystemB", "compare 4/13"),
        ("MV-2920", 0x2920, "SystemB", "compare 3/13"),
        ("MV-0705", 0x0705, "BimM112", "compare 3/13"),
        ("MV-0012", 0x0012, "Bcu1", "compare 3/13"),
    ] {
        let procedure = procedure_under_mask(mask_id, number, model, DownloadOptions::PARAMETERS, controls);

        assert_eq!(
            procedure,
            ["LdCtrlConnect", first, "compare 4/13", "compare 3/12", "LdCtrlDisconnect"],
            "{mask_id}"
        );
    }
}

#[test]
fn a_program_keeps_the_load_state_machines_that_are_its_own() {
    // A first program's procedure that also drives machine 4, which on a
    // System 7 device belongs to a second program. The fixture has none.
    let controls = r#"<LdCtrlConnect />
        <LdCtrlUnload LsmIdx="3" />
        <LdCtrlUnload LsmIdx="4" />
        <LdCtrlLoadCompleted LsmIdx="3" />
        <LdCtrlLoadCompleted LsmIdx="4" />
        <LdCtrlDisconnect />"#;
    let whole = ["LdCtrlConnect", "unload 3", "unload 4", "completed 3", "completed 4", "LdCtrlDisconnect"];

    // Without a second program the first still unloads its machine, and
    // does nothing else with it.
    let own = ["LdCtrlConnect", "unload 3", "unload 4", "completed 3", "LdCtrlDisconnect"];

    for (mask_id, number, model, split) in [
        ("MV-0705", 0x0705, "BimM112", true),
        ("MV-1900", 0x1900, "BimM112", true),
        ("MV-07B0", 0x07B0, "SystemB", false),
        ("MV-0020", 0x0020, "Bcu2", false),
        ("MV-0012", 0x0012, "Bcu1", false),
    ] {
        let procedure = procedure_under_mask(mask_id, number, model, DownloadOptions::PARAMETERS, controls);

        assert_eq!(procedure, if split { &own[..] } else { &whole[..] }, "{mask_id}");
    }
}

/// A full download of the fixture under another mask, as a program of PEI
/// type 7 that brings a procedure with a write of system property 3/16
/// and task segments at machines 0, 3 and 4.
fn build_with_task_segments(mask_id: &str, mask_number: u16, model: &str) -> crate::Build {
    let procedure = r#"<LoadProcedures><LoadProcedure><LdCtrlConnect />
        <LdCtrlDeclarePropDesc ObjIdx="3" PropId="16" PropType="PDT_UNSIGNED_CHAR" MaxElements="1"
            ReadAccess="0" WriteAccess="0" Writable="true" />
        <LdCtrlWriteProp ObjIdx="3" PropId="16" StartElement="1" Count="1" Verify="false" />
        <LdCtrlTaskSegment LsmIdx="0" Address="256" />
        <LdCtrlTaskSegment LsmIdx="3" Address="256" />
        <LdCtrlTaskSegment LsmIdx="4" Address="256" />
        <LdCtrlDisconnect /></LoadProcedure></LoadProcedures>
        <AssociationTable CodeSegment="M-00FA_A-0001-01-0000_AS-100" Offset="0" MaxEntries="1" />"#;

    build_under_mask(mask_id, mask_number, model, DownloadOptions::APPLICATION, |product| {
        product
            .replace("DefaultProcedure", "ProductProcedure")
            .replace(r#"PeiType="0""#, r#"PeiType="7""#)
            .replace("{options}", procedure)
    })
}

#[test]
fn a_task_segment_announces_the_program_whose_machine_it_names() {
    // The PEI type each task segment announces, by its machine: 7 where
    // the segment is the first program's, 0 where it is nobody's.
    for (mask_id, number, model, announced) in [
        // Machines 1 to 3 are the first program's.
        ("MV-0012", 0x0012, "Bcu1", vec![(0, 0), (3, 7), (4, 0)]),
        ("MV-07B0", 0x07B0, "SystemB", vec![(0, 0), (3, 7), (4, 0)]),
        // A BCU 2 also announces it at machine 0.
        ("MV-0020", 0x0020, "Bcu2", vec![(0, 7), (3, 7), (4, 0)]),
        // On System 7 the segment at machine 4 is not the first program's
        // to bring.
        ("MV-0705", 0x0705, "BimM112", vec![(0, 0), (3, 7)]),
    ] {
        let procedure = build_with_task_segments(mask_id, number, model).procedure.expect("the product brings one");
        let found: Vec<(u8, u8)> = procedure
            .controls()
            .iter()
            .filter_map(|control| match control.as_record() {
                Some(LoadControl::LdCtrlTaskSegment(task)) => {
                    Some((task.lsm_idx?, control.task_identity().expect("a task segment has an identity").pei_type))
                }
                _ => None,
            })
            .collect();

        assert_eq!(found, announced, "{mask_id}");
    }
}

#[test]
fn the_pei_type_goes_where_the_family_keeps_it_when_the_mask_names_no_place() {
    // The fixture mask names no place for the PEI type. A System 7 device
    // keeps it in property 16 of object 3, which the image holds as the
    // application's.
    let location = crate::ResourceLocation::app_property(2, 16, 0);

    for (mask_id, number, model, held) in [
        ("MV-0705", 0x0705, "BimM112", 7),
        ("MV-1900", 0x1900, "BimM112", 7),
        ("MV-07B0", 0x07B0, "SystemB", 0),
        ("MV-0020", 0x0020, "Bcu2", 0),
        ("MV-0012", 0x0012, "Bcu1", 0),
    ] {
        let image = build_with_task_segments(mask_id, number, model).image.expect("a full download builds an image");
        let segment = image.get(image.find(&location).expect("the written property has a segment")).expect("found");

        assert_eq!(segment.data(), [held], "{mask_id}");
    }
}

/// A full download of the fixture as a coupler at 1.1.23 under another
/// mask, whose procedure loads its router object.
///
/// The program asks for the current programming style where `current`
/// says so. The mask has its configuration under legacy version 1 in
/// place of the plain one where `legacy` says so, and names twisted pair
/// as its second medium too where `both_tp1` does.
fn coupler_under_mask(
    mask_id: &str,
    mask_number: u16,
    model: &str,
    current: bool,
    legacy: bool,
    both_tp1: bool,
) -> crate::Build {
    build_under_mask_of(
        mask_id,
        mask_number,
        model,
        DownloadOptions::APPLICATION | DownloadOptions::MEDIUM_CONFIGURATION,
        |master| {
            let mut master =
                master.replace("<LdCtrlConnect />", r#"<LdCtrlConnect /><LdCtrlLoad ObjType="6" Occurrence="1" />"#);

            if legacy {
                master = master.replace("<HawkConfigurationData>", r#"<HawkConfigurationData LegacyVersion="1">"#);
            }

            if both_tp1 {
                master = master
                    .replace(r#"MediumTypeRefId="MT-0""#, r#"MediumTypeRefId="MT-0" OtherMediumTypeRefId="MT-0""#);
            }

            master
        },
        |product| {
            let options = if current { r#"<Options LineCoupler0912NewProgrammingStyle="true" />"# } else { "" };

            product.replace("{options}", options)
        },
    )
}

#[test]
fn a_coupler_1_2_is_loaded_by_its_legacy_configuration_unless_its_program_asks_otherwise() {
    // Whether the build finds a procedure tells which configuration of the
    // mask it took: the fixture has one, plain or legacy.
    for (mask_id, number, current, legacy, found) in [
        ("MV-0912", 0x0912, false, true, true),
        ("MV-0912", 0x0912, true, true, false),
        ("MV-0912", 0x0912, true, false, true),
        ("MV-0912", 0x0912, false, false, false),
        ("MV-091A", 0x091A, false, true, true),
        ("MV-091A", 0x091A, true, false, true),
        // No other coupler has a legacy configuration to be loaded by.
        ("MV-0911", 0x0911, false, true, false),
        ("MV-0920", 0x0920, false, true, false),
        ("MV-0920", 0x0920, false, false, true),
    ] {
        let built = coupler_under_mask(mask_id, number, "Bcu1", current, legacy, false);

        assert_eq!(built.procedure.is_some(), found, "{mask_id} current={current} legacy={legacy}");
    }
}

#[test]
fn only_a_coupler_between_two_twisted_pair_segments_runs_as_a_repeater() {
    // A repeater has its router object's coupler type (property 59)
    // written.
    for (mask_id, number, model, current, legacy, both_tp1, repeater) in [
        // Coupler 1.2 couples twisted pair, though its mask names one
        // medium. It is set up so in the current programming style only.
        ("MV-0912", 0x0912, "Bcu1", true, false, false, true),
        ("MV-0912", 0x0912, "Bcu1", false, true, false, false),
        // The KNXnet/IP router does not.
        ("MV-091A", 0x091A, "Bcu1", true, false, false, false),
        ("MV-091A", 0x091A, "Bcu1", false, true, false, false),
        // Any other coupler does where Master Data names twisted pair on
        // both sides.
        ("MV-0920", 0x0920, "Bcu1", true, false, false, false),
        ("MV-0920", 0x0920, "Bcu1", true, false, true, true),
        ("MV-2920", 0x2920, "SystemB", true, false, false, false),
        ("MV-2920", 0x2920, "SystemB", true, false, true, true),
    ] {
        let built = coupler_under_mask(mask_id, number, model, current, legacy, both_tp1);
        let procedure = built.procedure.expect("the fixture mask has a load procedure");
        let coupler_type = procedure.controls().iter().any(|control| {
            matches!(control.as_record(), Some(LoadControl::LdCtrlWriteProp(write))
                if write.obj_type == Some(6) && write.prop_id == 59)
        });

        assert_eq!(coupler_type, repeater, "{mask_id} current={current} both_tp1={both_tp1}");
    }
}

#[test]
fn a_load_state_machine_in_memory_takes_its_event_where_the_mask_places_its_control() {
    // A mask whose load state machines are driven through memory. Its
    // application's machine has its control at `control` and its state at
    // B6ECh, and the mask's procedure loads it.
    let run = |control: u32, state: u8| {
        let resources = format!(
            r#"<Resource Name="ApplicationLoadControl" Access="remote">
              <Location AddressSpace="StandardMemory" StartAddress="{control}"/>
              <ResourceType Length="11"/><AccessRights Read="Runtime" Write="Configuration"/></Resource>
            <Resource Name="ApplicationLoadStatus" Access="remote">
              <Location AddressSpace="StandardMemory" StartAddress="46828"/>
              <ResourceType Length="1"/><AccessRights Read="Runtime" Write="None"/></Resource>"#
        );
        let xml = MASTER_DATA
            .replace("{features}", r#"<Feature Name="PropertyMappedLsms" Value="0" />"#)
            .replace("{resources}", &resources)
            .replace("<LdCtrlConnect />", r#"<LdCtrlConnect /><LdCtrlLoad LsmIdx="3" />"#);
        let catalog: Arc<MasterData> = Arc::new(xml.parse().expect("fixture Master Data parses"));

        let mut target = Fake::new(0x0012);
        target.memory.insert(0xB6EC, state);
        let outcome = load(&catalog, &mut target, &mut NoCallbacks);

        (outcome.result, writes(&target).iter().map(|write| (*write).to_owned()).collect::<Vec<_>>())
    };

    // The event goes to the control: machine 3 and the load event, then
    // the event's ten octets. A machine that answers "loading" is loaded.
    let (result, written) = run(0x104, 2);
    result.expect("the download completes");
    assert_eq!(written, ["write 0x104 3100000000000000000000", "write 0x100 01020304"]);

    // One in any other state stops the download.
    let (result, written) = run(0x104, 1);
    assert!(
        matches!(&result, Err(LoadError::Execution(error))
            if matches!(error.kind, crate::interp::ExecutionErrorKind::UnexpectedLoadState { expected: 2, actual: 1 })),
        "{result:?}"
    );
    assert_eq!(written, ["write 0x104 3100000000000000000000"]);

    // The place is the mask's to name.
    let (result, written) = run(0x200, 2);
    result.expect("the download completes");
    assert_eq!(written, ["write 0x200 3100000000000000000000", "write 0x100 01020304"]);
}

#[test]
fn an_application_download_leaves_the_individual_address_in_the_image_alone() {
    // The address is programmed on its own. Where a family keeps it in
    // the memory a program's segment covers, its two octets are not sent.
    for (mask_id, number, model, segment, address) in [
        ("MV-0012", 0x0012, "Bcu1", 0x100, Some(0x117)),
        ("MV-1012", 0x1012, "Bcu1", 0x100, Some(0x117)),
        ("MV-0020", 0x0020, "Bcu2", 0x100, Some(0x117)),
        ("MV-0700", 0x0700, "BimM112", 0x4000, Some(0x4001)),
        ("MV-0705", 0x0705, "BimM112", 0x4000, Some(0x4001)),
        ("MV-5705", 0x5705, "BimM112", 0x4000, Some(0x4001)),
        ("MV-07B0", 0x07B0, "SystemB", 0x100, None),
        ("MV-0911", 0x0911, "Bcu1", 0x100, None),
        ("MV-091A", 0x091A, "Bcu1", 0x100, None),
        ("MV-1900", 0x1900, "BimM112", 0x4000, None),
    ] {
        let (_, valid) = segment_under_mask(mask_id, number, model, segment);

        let mut expected = vec![0xFF; 32];

        if let Some(address) = address {
            let at = (address - segment) as usize;
            expected[at..at + 2].fill(0);
        }

        assert_eq!(valid, expected, "{mask_id}");
    }
}

#[test]
fn a_coupler_before_firmware_2_keeps_its_registers_whatever_its_program_holds() {
    let mut fixed = vec![0xAA; 32];

    for (offset, value) in [
        (0x0D, 0xFF),
        (0x12, 0xC3),
        (0x13, 0xC3),
        (0x14, 0xC3),
        (0x15, 0xC3),
        (0x16, 0x01),
        (0x1A, 0xFF),
        (0x1B, 0xCC),
        (0x1C, 0xFF),
    ] {
        fixed[offset] = value;
    }

    for (mask_id, number, model, registers) in [
        ("MV-0900", 0x0900, "Bcu1", true),
        ("MV-0911", 0x0911, "Bcu1", true),
        ("MV-0912", 0x0912, "Bcu1", true),
        ("MV-091A", 0x091A, "Bcu1", true),
        // A later coupler, a media coupler and end devices hold what
        // their program holds.
        ("MV-0920", 0x0920, "Bcu1", false),
        ("MV-1900", 0x1900, "BimM112", false),
        ("MV-0012", 0x0012, "Bcu1", false),
        ("MV-07B0", 0x07B0, "SystemB", false),
    ] {
        let (data, _) = segment_under_mask(mask_id, number, model, 0x100);

        assert_eq!(data, if registers { fixed.clone() } else { vec![0xAA; 32] }, "{mask_id}");
    }
}

#[test]
fn a_loaded_coupler_reports_what_it_passes_on_to_the_devices_behind_it() {
    // The fixture as a coupler whose device object holds its routing
    // length, loaded at its own address.
    let catalog = coupler_catalog(ROUTING_LENGTH_RESOURCE);
    let configured = coupler_device(&catalog, false);

    let mut target = Fake::new(COUPLER_MASK);
    target.properties.insert((0, 58), vec![0, 55]);

    let request = LoadRequest {
        device: &configured,
        master_data: &catalog,
        options: DownloadOptions::APPLICATION,
        access_key: None,
        local: Domain::new(Medium::Tp1, None),
        path: &DIRECT,
        ip_routing: false,
        local_address: None,
    };
    let outcome = block_on(load_device(
        &mut target,
        &mut NoNetwork,
        request,
        DeviceProgrammingState::default(),
        &mut NoCallbacks,
    ));
    outcome.result.expect("the download completes");

    assert_eq!(outcome.coupler_lengths, [(configured.individual_address, 55)]);

    // A device that is no coupler reports nothing, whatever it holds there.
    let mut target = Fake::new(0x0012);
    target.properties.insert((0, 58), vec![0, 55]);

    let outcome = load_past(&mut target, &DIRECT, None);
    outcome.result.expect("the download completes");

    assert!(outcome.coupler_lengths.is_empty());
}

#[test]
fn a_long_connection_is_bounded_by_what_each_coupler_on_its_way_passes() {
    let mut target = Fake::new(0x0012)
        .with_coupler(LINE_COUPLER, &[(58, &[0, 100])])
        .with_coupler(SEGMENT_COUPLER, &[(58, &[0, 60])]);
    target.max_apdu = 200;

    let outcome = load_behind(&mut target, &[LINE_COUPLER, SEGMENT_COUPLER], None);
    outcome.result.expect("the download completes");

    // Each coupler is asked once, in path order, and the shortest bounds
    // the connection.
    assert_eq!(target.path_calls(), [
        "coupler 1.2.0 connect",
        "coupler 1.2.0 read 58",
        "coupler 1.2.0 disconnect",
        "coupler 1.1.100 connect",
        "coupler 1.1.100 read 58",
        "coupler 1.1.100 disconnect",
        "limit 60",
    ]);
    assert_eq!(outcome.state.used_max_apdu, Some(60));
}

#[test]
fn a_connection_at_a_standard_frame_asks_no_coupler() {
    let mut target = Fake::new(0x0012).with_coupler(LINE_COUPLER, &[(58, &[0, 100])]);
    load_behind(&mut target, &[LINE_COUPLER], None).result.expect("the download completes");

    assert!(target.path_calls().is_empty());
}

#[test]
fn a_coupler_that_gives_no_length_passes_standard_frames_and_ends_the_asking() {
    // Reached, but with neither its routing length (the fixture's coupler
    // does not even describe the property) nor an APDU length of its own:
    // the coupler behind it is not asked any more.
    let mut target = Fake::new(0x0012).with_coupler(LINE_COUPLER, &[]).with_coupler(SEGMENT_COUPLER, &[(58, &[0, 60])]);
    target.max_apdu = 200;

    let outcome = load_behind(&mut target, &[LINE_COUPLER, SEGMENT_COUPLER], None);

    assert_eq!(target.path_calls(), [
        "coupler 1.2.0 connect",
        "coupler 1.2.0 read 56",
        "coupler 1.2.0 disconnect",
        "limit 15"
    ]);
    assert_eq!(outcome.state.used_max_apdu, Some(15));

    // Its own APDU length stands in for a routing length it lacks.
    let mut target = Fake::new(0x0012).with_coupler(LINE_COUPLER, &[(56, &[40])]);
    target.max_apdu = 200;

    let outcome = load_behind(&mut target, &[LINE_COUPLER], None);
    assert_eq!(outcome.state.used_max_apdu, Some(40));

    // A length no frame has is none.
    for reported in [10u16, 255] {
        let mut target = Fake::new(0x0012).with_coupler(LINE_COUPLER, &[(58, &reported.to_be_bytes())]);
        target.max_apdu = 200;

        let outcome = load_behind(&mut target, &[LINE_COUPLER], None);

        assert_eq!(outcome.state.used_max_apdu, Some(15), "a coupler reporting {reported}");
    }
}

#[test]
fn a_coupler_that_cannot_be_reached_bounds_nothing() {
    let mut target = Fake::new(0x0012).with_coupler(SEGMENT_COUPLER, &[(58, &[0, 60])]);
    target.max_apdu = 200;

    let outcome = load_behind(&mut target, &[LINE_COUPLER, SEGMENT_COUPLER], None);
    outcome.result.expect("the download completes");

    assert_eq!(target.path_calls()[0], "coupler 1.2.0 connect");
    assert_eq!(outcome.state.used_max_apdu, Some(60));

    let mut target = Fake::new(0x0012);
    target.max_apdu = 200;

    let outcome = load_behind(&mut target, &[LINE_COUPLER], None);

    assert_eq!(outcome.state.used_max_apdu, Some(200));
}

#[test]
fn the_projects_ceiling_bounds_a_connection_before_any_coupler() {
    // A ceiling at a standard frame leaves nothing to ask a coupler for.
    let mut target = Fake::new(0x0012).with_coupler(LINE_COUPLER, &[(58, &[0, 100])]);
    target.max_apdu = 200;

    let outcome = load_behind(&mut target, &[LINE_COUPLER], Some(15));

    assert_eq!(target.path_calls(), ["limit 15"]);
    assert_eq!(outcome.state.used_max_apdu, Some(15));

    // Above one, the shorter of ceiling and path bounds.
    let mut target = Fake::new(0x0012).with_coupler(LINE_COUPLER, &[(58, &[0, 100])]);
    target.max_apdu = 200;

    let outcome = load_behind(&mut target, &[LINE_COUPLER], Some(80));
    assert_eq!(outcome.state.used_max_apdu, Some(80));
}

#[test]
fn a_coupler_without_a_routing_length_is_asked_for_its_own_apdu_length() {
    let reads = |target: &Fake| -> Vec<String> {
        target.calls.iter().filter(|call| call.starts_with("read ")).cloned().collect()
    };
    let load_coupler = |catalog: &Arc<MasterData>, target: &mut Fake| {
        let configured = coupler_device(catalog, false);
        let request = LoadRequest {
            device: &configured,
            master_data: catalog,
            options: DownloadOptions::APPLICATION,
            access_key: None,
            local: Domain::new(Medium::Tp1, None),
            path: &DIRECT,
            ip_routing: false,
            local_address: None,
        };
        block_on(load_device(target, &mut NoNetwork, request, DeviceProgrammingState::default(), &mut NoCallbacks))
            .result
            .expect("the download completes");
    };

    // The routing length answers: nothing else is asked.
    let placed = coupler_catalog(ROUTING_LENGTH_RESOURCE);

    let mut target = Fake::new(COUPLER_MASK);
    target.properties.insert((0, 58), vec![0, 55]);
    load_coupler(&placed, &mut target);

    assert_eq!(reads(&target), ["read Index(0) pid 58"]);

    // Without it (the fixture does not even describe the property) the
    // device object's APDU length is read, and a device that has neither
    // still downloads.
    let mut target = Fake::new(COUPLER_MASK);
    load_coupler(&placed, &mut target);

    assert_eq!(reads(&target), ["read Index(0) pid 56"]);

    // So is a coupler whose mask places no routing length at all.
    let mut target = Fake::new(COUPLER_MASK);
    load_coupler(&coupler_catalog(""), &mut target);

    assert_eq!(reads(&target), ["read Index(0) pid 56"]);

    // A device that is no coupler is asked for neither, whatever its mask
    // names.
    let mut target = Fake::new(0x0012);
    target.properties.insert((0, 58), vec![0, 55]);
    load(&catalog("", ROUTING_LENGTH_RESOURCE), &mut target, &mut NoCallbacks).result.expect("the download completes");

    assert_eq!(reads(&target), [] as [&str; 0]);
}

#[test]
fn a_device_that_cannot_say_what_it_is_has_no_address_on_record() {
    // A System 300 device names its exact mask in a property, which this
    // one does not have.
    let catalog = catalog("", "");
    let mut target = Fake::new(0x0300);
    let outcome = load(&catalog, &mut target, &mut NoCallbacks);

    assert!(matches!(outcome.result, Err(LoadError::Access(_))), "{:?}", outcome.result);

    // Something answered at the address; which device is not known.
    assert!(!outcome.state.individual_address_loaded);
}

#[test]
fn an_unknown_mask_stops_after_the_connection() {
    let catalog = catalog("", "");
    let mut target = Fake::new(0x0701);
    let outcome = load(&catalog, &mut target, &mut NoCallbacks);

    assert!(matches!(outcome.result, Err(LoadError::Profile { ref mask, .. }) if mask == "MV-0701"));

    // The address answered; nothing of the application was loaded.
    assert!(outcome.state.individual_address_loaded);
    assert!(!outcome.state.application_program_loaded);
}

#[test]
fn a_protected_device_is_authorized_with_the_callers_key() {
    let catalog = catalog(r#"<Feature Name="AuthorizeLevels" Value="3" />"#, "");
    let mut target = Fake::new(0x0012);
    target.keys.insert(0x1122_3344, 1);

    let outcome = load(&catalog, &mut target, &mut Key(Some(0x1122_3344)));
    outcome.result.expect("the caller's key grants level 1");

    assert_eq!(target.calls[2..4], ["authorize ffffffff", "authorize 11223344"]);

    // The download locks the device with it, so the caller learns it.
    assert_eq!(outcome.supplied_access_key, Some(0x1122_3344));

    // A wrong key is refused and not reported.
    let mut target = Fake::new(0x0012);
    target.keys.insert(0x1122_3344, 1);

    let outcome = load(&catalog, &mut target, &mut Key(Some(0x5566_7788)));
    assert!(matches!(outcome.result, Err(LoadError::AccessDenied { .. })));
    assert_eq!(outcome.supplied_access_key, None);

    // Without a key the download is refused before anything is written.
    let mut target = Fake::new(0x0012);
    let outcome = load(&catalog, &mut target, &mut Key(None));
    assert_eq!(outcome.result, Err(LoadError::AccessDenied { level: 15 }));
    assert!(!target.calls.iter().any(|call| call.starts_with("write")));
}

#[test]
fn another_manufacturers_device_is_refused_before_building() {
    let catalog = catalog("", MANUFACTURER_RESOURCE);
    let mut target = Fake::new(0x0012);
    target.properties.insert((0, 12), vec![0x00, 0x01]);

    let outcome = load(&catalog, &mut target, &mut NoCallbacks);

    assert_eq!(outcome.result, Err(LoadError::IncompatibleManufacturer { device: 0x0001, program: 0x00FA }));

    // The program's own manufacturer passes.
    let mut target = Fake::new(0x0012);
    target.properties.insert((0, 12), vec![0x00, 0xFA]);
    load(&catalog, &mut target, &mut NoCallbacks).result.expect("the manufacturers agree");
}

/// A program that announces the device's manufacturer in its task segments
/// is made for hardware that ships with another manufacturer's application.
/// What the device holds tells whether it is that hardware.
#[test]
fn a_program_for_anothers_hardware_takes_a_device_holding_the_original_manufacturers_application() {
    const APPLICATION_ID: &str = r#"<Resource Name="ApplicationId" Access="remote">
      <Location AddressSpace="SystemProperty" InterfaceObjectRef="3" PropertyID="13" StartAddress="0"/>
      <ResourceType Length="5"/><AccessRights Read="Runtime" Write="None"/></Resource>"#;
    const OPTION: &str = r#"<Options LegacyPatchManufacturerIdInTaskSegment="true" />"#;

    let catalog = catalog("", APPLICATION_ID);

    // The fixture program, sold as it is or as one first made for 00FC.
    let load_onto = |id: &str, held: [u8; 2]| {
        let xml = PRODUCT.replace("M-00FA_A-0001-01-0000", id).replace("{options}", OPTION).replace("{secure}", "");
        let product = ProductData::from_mtxml_str(&xml)
            .expect("fixture product parses")
            .bind_master_data(Arc::clone(&catalog))
            .expect("fixture document binds");
        let configured = Device::new(
            &product,
            InstallationConfiguration::new(IndividualAddress::new(1, 1, 23)),
            &EncodedConfiguration::default(),
            ResolvedKeyMaterial::default(),
        )
        .expect("fixture device normalizes");
        let mut target = Fake::new(0x0012);
        target.properties.insert((3, 13), vec![held[0], held[1], 0x00, 0x01, 0x01]);

        let request = LoadRequest {
            device: &configured,
            master_data: &catalog,
            options: DownloadOptions::APPLICATION,
            access_key: None,
            local: Domain::new(Medium::Tp1, None),
            path: &DIRECT,
            ip_routing: false,
            local_address: None,
        };

        block_on(load_device(&mut target, &mut NoNetwork, request, DeviceProgrammingState::default(), &mut NoCallbacks))
            .result
    };
    let refused = Err(LoadError::IncompatibleManufacturer { device: 0x00FC, program: 0x00FA });

    load_onto("M-00FA_A-0001-01-0000", [0x00, 0xFA]).expect("the device holds the program's manufacturer");

    assert_eq!(load_onto("M-00FA_A-0001-01-0000", [0x00, 0xFC]), refused);

    load_onto("M-00FA_A-0001-01-0000-O00FC", [0x00, 0xFC]).expect("the device holds the original manufacturer");
    load_onto("M-00FA_A-0001-01-0000-O00FC", [0x00, 0xFA]).expect("the device holds the program's manufacturer");

    assert_eq!(
        load_onto("M-00FA_A-0001-01-0000-O00FB", [0x00, 0xFC]),
        Err(LoadError::IncompatibleManufacturer { device: 0x00FC, program: 0x00FA })
    );
}

#[test]
fn a_device_of_the_programs_compatibility_group_is_loaded() {
    // Master Data groups the program's manufacturer 00FA with 00FB and
    // leaves 00FC to itself.
    const GROUPS: &str = r#"<Manufacturers>
      <Manufacturer Id="M-00FA" Name="Program" KnxManufacturerId="250" CompatibilityGroup="250"/>
      <Manufacturer Id="M-00FB" Name="Sibling" KnxManufacturerId="251" CompatibilityGroup="250"/>
      <Manufacturer Id="M-00FC" Name="Stranger" KnxManufacturerId="252"/>
    </Manufacturers><MaskVersions>"#;

    let xml = MASTER_DATA
        .replace("<MaskVersions>", GROUPS)
        .replace("{features}", "")
        .replace("{resources}", MANUFACTURER_RESOURCE);
    let catalog: Arc<MasterData> = Arc::new(xml.parse().expect("fixture Master Data parses"));

    let mut target = Fake::new(0x0012);
    target.properties.insert((0, 12), vec![0x00, 0xFB]);
    load(&catalog, &mut target, &mut NoCallbacks).result.expect("the manufacturers share a group");

    let mut target = Fake::new(0x0012);
    target.properties.insert((0, 12), vec![0x00, 0xFC]);

    let outcome = load(&catalog, &mut target, &mut NoCallbacks);

    assert_eq!(outcome.result, Err(LoadError::IncompatibleManufacturer { device: 0x00FC, program: 0x00FA }));
}

/// The application's load state and identifier, in memory.
const PARTIAL_RESOURCES: &str = r#"
<Resource Name="ApplicationLoadStatus" Access="remote"><Location AddressSpace="StandardMemory" StartAddress="267"/>
  <ResourceType Length="1"/><AccessRights Read="Runtime" Write="None"/></Resource>
<Resource Name="ApplicationId" Access="remote"><Location AddressSpace="StandardMemory" StartAddress="260"/>
  <ResourceType Length="5"/><AccessRights Read="Runtime" Write="None"/></Resource>"#;

/// The configured program's identifier: manufacturer 00FA, number 0001,
/// version 01.
const PROGRAM: [u8; 5] = [0x00, 0xFA, 0x00, 0x01, 0x01];

/// A device whose application slot is in `state` and holds `program`.
fn holding(state: u8, program: [u8; 5]) -> Fake {
    let mut target = Fake::new(0x0012);
    target.memory.insert(267, state);

    for (offset, byte) in program.into_iter().enumerate() {
        target.memory.insert(260 + offset as u32, byte);
    }

    target
}

fn load_options(
    catalog: &Arc<MasterData>,
    product_options: &str,
    target: &mut Fake,
    options: DownloadOptions,
    callbacks: &mut impl LoadCallbacks,
) -> LoadOutcome {
    let configured = device_with(catalog, product_options);
    let request = LoadRequest {
        device: &configured,
        master_data: catalog,
        options,
        access_key: None,
        local: Domain::new(Medium::Tp1, None),
        path: &DIRECT,
        ip_routing: false,
        local_address: None,
    };
    block_on(load_device(target, &mut NoNetwork, request, DeviceProgrammingState::default(), callbacks))
}

#[test]
fn a_partial_download_needs_the_configured_program_loaded() {
    let catalog = catalog("", PARTIAL_RESOURCES);
    let mut target = holding(1, PROGRAM);
    let outcome = load_options(&catalog, "", &mut target, DownloadOptions::parameters(), &mut NoCallbacks);
    outcome.result.expect("the device holds the program");

    assert!(outcome.state.parameters_loaded && !outcome.state.communication_part_loaded);

    // An unloaded slot or another program refuses an explicit partial
    // download before anything is written.
    for mut target in [holding(0, PROGRAM), holding(1, [0x00, 0xFA, 0x00, 0x02, 0x01])] {
        let outcome = load_options(&catalog, "", &mut target, DownloadOptions::parameters(), &mut NoCallbacks);

        assert!(matches!(outcome.result, Err(LoadError::DifferentApplicationLoaded { .. })), "{:?}", outcome.result);
        assert!(!target.calls.iter().any(|call| call.starts_with("write")));
    }
}

#[test]
fn a_product_preferring_partial_downloads_falls_back_to_full_when_confirmed() {
    let catalog = catalog("", PARTIAL_RESOURCES);
    let prefers = r#"<Options PreferPartialDownloadIfApplicationLoaded="true" PromptBeforeFullDownload="true" />"#;

    // Holding the program, the full download runs as a partial one.
    let mut target = holding(1, PROGRAM);
    let outcome = load_options(&catalog, prefers, &mut target, DownloadOptions::APPLICATION, &mut NoCallbacks);
    outcome.result.expect("the partial download runs");

    // Without it, the full download needs the caller's confirmation.
    let mut target = holding(0, PROGRAM);
    let outcome = load_options(&catalog, prefers, &mut target, DownloadOptions::APPLICATION, &mut Confirm(false));

    assert_eq!(outcome.result, Err(LoadError::Cancelled));

    let mut target = holding(0, PROGRAM);
    let outcome = load_options(&catalog, prefers, &mut target, DownloadOptions::APPLICATION, &mut Confirm(true));
    outcome.result.expect("the confirmed full download runs");
}

#[test]
fn a_locking_download_sets_the_keys_from_the_granted_level_to_level_two() {
    let catalog = catalog(r#"<Feature Name="AuthorizeLevels" Value="3" />"#, "");
    let configured = device(&catalog);

    let mut target = Fake::new(0x0012);
    target.keys.insert(NO_KEY, 0);

    let request = LoadRequest {
        device: &configured,
        master_data: &catalog,
        options: DownloadOptions::APPLICATION | DownloadOptions::LOCK_DEVICE,
        access_key: Some(0x0BAD_CAFE),
        local: Domain::new(Medium::Tp1, None),
        path: &DIRECT,
        ip_routing: false,
        local_address: None,
    };
    block_on(load_device(&mut target, &mut NoNetwork, request, DeviceProgrammingState::default(), &mut NoCallbacks))
        .result
        .expect("the unprotected device downloads");

    // The project's key is tried first; the unprotected key grants level 0.
    let keys: Vec<&str> = target.calls.iter().map(String::as_str).filter(|call| call.starts_with("key")).collect();

    assert_eq!(keys, ["key 0 0badcafe", "key 1 0badcafe", "key 2 0badcafe"]);
    assert_eq!(target.calls[2..4], ["authorize 0badcafe", "authorize ffffffff"]);
}

// ------------------------------------------------------------------------
// Security reconciliation
// ------------------------------------------------------------------------

const FDSK: [u8; 16] = [0xF0; 16];
const TOOL_KEY: [u8; 16] = [0x70; 16];
const SERIAL: [u8; 6] = [0, 0xFA, 0, 0, 0, 23];

/// The secure-capable fixture device; with `secure`, the project wants Data
/// Secure with its tool key, knowing the FDSK.
fn secure_device(catalog: &Arc<MasterData>, secure: bool) -> Device {
    secure_device_with(catalog, secure, "")
}

/// As [`secure_device`], with more `attributes` of the program.
fn secure_device_with(catalog: &Arc<MasterData>, secure: bool, attributes: &str) -> Device {
    let product = ProductData::from_mtxml_str(
        &PRODUCT.replace("{options}", "").replace("{secure}", &format!(r#" IsSecureEnabled="true"{attributes}"#)),
    )
    .expect("fixture product parses")
    .bind_master_data(Arc::clone(catalog))
    .expect("fixture document binds");
    let mut keys = ResolvedKeyMaterial::default().with_serial_number(SERIAL).with_fdsk(FDSK);

    if secure {
        keys = keys.with_tool_key(TOOL_KEY).with_application_security(SecurityConfig::new(
            Vec::new(),
            Vec::new(),
            Vec::new(),
        ));
    }

    Device::new(
        &product,
        InstallationConfiguration::new(IndividualAddress::new(1, 1, 23)),
        &EncodedConfiguration::default(),
        keys,
    )
    .expect("fixture device normalizes")
}

/// A secure-capable KNXnet/IP product whose IP configuration the tool
/// manages, with `keys`.
fn ip_secure_device(catalog: &Arc<MasterData>, keys: ResolvedKeyMaterial) -> Device {
    let product = ProductData::from_mtxml_str(
        &as_ip(PRODUCT).replace("{options}", "").replace("{secure}", r#" IsSecureEnabled="true" IPConfig="Tool""#),
    )
    .expect("fixture product parses")
    .bind_master_data(Arc::clone(catalog))
    .expect("fixture document binds");

    let mut installation = InstallationConfiguration::new(IndividualAddress::new(1, 1, 23));
    installation.topology.ip = Some(crate::provider::ToolManagedIpConfiguration::new(
        zweidraehte_project::ProjectInstallationId::new(1, 1).expect("in range"),
        zweidraehte_project::IpAssignment::AutomaticDhcp,
        [224, 0, 23, 12],
        16,
    ));
    Device::new(&product, installation, &EncodedConfiguration::default(), keys).expect("fixture device normalizes")
}

#[test]
fn switching_an_ip_secure_device_off_returns_its_ip_security_to_the_factory_state() {
    let catalog = ip_catalog("");
    let configured =
        ip_secure_device(&catalog, ResolvedKeyMaterial::default().with_serial_number(SERIAL).with_fdsk(FDSK));
    let request = LoadRequest {
        device: &configured,
        master_data: &catalog,
        options: DownloadOptions::APPLICATION,
        access_key: None,
        local: Domain::new(Medium::Tp1, None),
        path: &DIRECT,
        ip_routing: false,
        local_address: None,
    };
    let mut target = secure_target(true, Some(TOOL_KEY));

    let state = DeviceProgrammingState { loaded_key: LoadedKey::Key(TOOL_KEY.into()), ..Default::default() };
    let outcome = block_on(load_device(&mut target, &mut NoNetwork, request, state, &mut NoCallbacks));

    // The rest of the fixture download may fail; the reconciliation is what
    // is checked.
    let _ = outcome.result;
    let calls: Vec<&str> = target.calls.iter().map(String::as_str).collect();
    let reset = calls.iter().position(|call| *call == "master reset 7").expect("the device is reset");

    let off = calls.iter().position(|call| *call == "mode off").expect("the mode goes off");

    // Every family the device has goes plain, a missing one is skipped,
    // and the tables return to their factory values before the mode.
    assert_eq!(calls[reset + 5..off], [
        "ip family 3 off",
        "ip family 5 off",
        "ip pid 92[1] f0",
        "ip pid 97[0] 00",
        "ip pid 93[0] 00",
        "ip pid 93[1] e9",
    ]);
}

/// A project that runs an IP Secure device plainly, but knows neither its
/// FDSK nor a tool key, still returns its IP security to the factory state
/// while loading its address. The device authentication code cannot become
/// the FDSK again, which the load reports.
#[test]
fn switching_ip_security_off_without_the_fdsk_reports_the_kept_device_authentication_code() {
    let catalog = ip_catalog("");
    let configured = ip_secure_device(&catalog, ResolvedKeyMaterial::default().with_serial_number(SERIAL));
    let request = LoadRequest {
        device: &configured,
        master_data: &catalog,
        options: DownloadOptions::APPLICATION
            | DownloadOptions::INDIVIDUAL_ADDRESS
            | DownloadOptions::SERIAL_NUMBER_AND_ADDRESS_VALID,
        access_key: None,
        local: Domain::new(Medium::Tp1, None),
        path: &DIRECT,
        ip_routing: false,
        local_address: None,
    };

    // The device is secured under the key the project recorded last.
    let mut target = secure_target(true, Some(TOOL_KEY));
    target.descriptor = 0x5012; // The fixture's KNX/IP mask, see `as_ip`.
    let mut network =
        Network { serials: HashMap::from([(SERIAL, TARGET)]), sync_keys: vec![TOOL_KEY], ..Default::default() };
    let state = DeviceProgrammingState { loaded_key: LoadedKey::Key(TOOL_KEY.into()), ..Default::default() };
    let outcome = block_on(load_device(&mut target, &mut network, request, state, &mut NoCallbacks));

    // The rest of the fixture download may fail; the reconciliation is what
    // is checked.
    let calls: Vec<&str> = target.calls.iter().map(String::as_str).collect();
    let off = calls.iter().position(|call| *call == "mode off").expect("the mode goes off");
    let families = calls.iter().position(|call| *call == "ip family 3 off").expect("the families go plain");

    assert!(families < off, "{calls:?}");
    assert!(!calls[families..off].contains(&"ip pid 92[1] f0"), "no code is written: {calls:?}");
    assert!(outcome.warnings.contains(&LoadWarning::DeviceAuthenticationCodeKept), "{:?}", outcome.warnings);
}

#[test]
fn over_ip_routing_an_ip_configuration_change_runs_as_a_network_download_of_the_device_where_it_is() {
    let catalog = ip_catalog("");
    let keys = ResolvedKeyMaterial::default().with_serial_number(SERIAL).with_fdsk(FDSK).with_tool_key(TOOL_KEY);
    let configured = ip_secure_device(&catalog, keys);
    let run = |ip_routing: bool| {
        let request = LoadRequest {
            device: &configured,
            master_data: &catalog,
            options: DownloadOptions::IP_CONFIGURATION,
            access_key: None,
            local: Domain::new(Medium::Ip, None),
            path: &DIRECT,
            ip_routing,
            local_address: None,
        };
        let mut network =
            Network { serials: HashMap::from([(SERIAL, TARGET)]), sync_keys: vec![TOOL_KEY], ..Default::default() };
        let state = DeviceProgrammingState {
            serial_number: Some(SERIAL),
            loaded_key: LoadedKey::Key(TOOL_KEY.into()),
            ..Default::default()
        };
        let mut target = secure_target(true, Some(TOOL_KEY));
        let _ = block_on(load_device(&mut target, &mut network, request, state, &mut NoCallbacks));
        network.calls
    };

    // The device is taken by its known serial number at its address, with
    // no check of that address, and synchronised under its key.
    assert_eq!(run(true)[..2], ["serial?", "sync key 70"]);

    // Through an interface the same request touches no network service.
    assert!(run(false).is_empty());
}

/// A secure-capable device with its serial number, answering `key`.
fn secure_target(on: bool, key: Option<[u8; 16]>) -> Fake {
    let mut target = Fake::new(0x0012);
    target.properties.insert((0, 11), SERIAL.to_vec());
    target.security_on = on;
    target.device_key = key;
    target.fdsk = Some(FDSK);

    target
}

fn load_secure(
    secure: bool,
    target: &mut Fake,
    state: DeviceProgrammingState,
    callbacks: &mut impl LoadCallbacks,
) -> LoadOutcome {
    load_secure_with(DownloadOptions::APPLICATION, &mut NoNetwork, secure, target, state, callbacks)
}

fn load_secure_with(
    options: DownloadOptions,
    network: &mut impl NetworkConfiguration,
    secure: bool,
    target: &mut Fake,
    state: DeviceProgrammingState,
    callbacks: &mut impl LoadCallbacks,
) -> LoadOutcome {
    load_secure_over(&DIRECT, options, network, secure, target, state, callbacks)
}

fn load_secure_over(
    path: &CommunicationPath,
    options: DownloadOptions,
    network: &mut impl NetworkConfiguration,
    secure: bool,
    target: &mut Fake,
    state: DeviceProgrammingState,
    callbacks: &mut impl LoadCallbacks,
) -> LoadOutcome {
    let catalog = catalog("", "");
    let configured = secure_device(&catalog, secure);
    let request = LoadRequest {
        device: &configured,
        master_data: &catalog,
        options,
        access_key: None,
        local: Domain::new(Medium::Tp1, None),
        path,
        ip_routing: false,
        local_address: None,
    };
    block_on(load_device(target, network, request, state, callbacks))
}

/// A device secured under the project's tool key, loaded through an
/// interface sending `interface` octets and past `coupler`, a coupler whose
/// own APDU length is what it passes on.
fn load_secured_past(interface: u16, coupler: Option<u8>) -> (LoadOutcome, Fake) {
    let mut target = secure_target(true, Some(TOOL_KEY));
    target.interface_apdu = interface;
    target.max_apdu = 55;

    let mut path = CommunicationPath::direct();

    if let Some(passes) = coupler {
        target = target.with_coupler(LINE_COUPLER, &[(56, &[passes])]);
        path.couplers.push(path_coupler(LINE_COUPLER, Medium::Tp1, Medium::Tp1, true));
    }

    let state = DeviceProgrammingState { loaded_key: LoadedKey::Key(TOOL_KEY.into()), ..Default::default() };
    let outcome = load_secure_over(
        &path,
        DownloadOptions::APPLICATION,
        &mut NoNetwork,
        true,
        &mut target,
        state,
        &mut NoCallbacks,
    );
    (outcome, target)
}

#[test]
fn a_secured_load_needs_a_way_that_carries_a_key_write_in_its_envelope() {
    // A key write of 21 octets inside the 13 of its envelope.
    let (outcome, _) = load_secured_past(34, None);
    outcome.result.expect("an interface sending 34 octets carries it");

    let (outcome, target) = load_secured_past(33, None);

    assert_eq!(
        outcome.result,
        Err(LoadError::InsufficientApduLength {
            available: 33,
            required: 34,
            restricted_by: ApduRestriction::Interface
        })
    );

    // The download's own connection is never opened.
    assert!(!target.calls.iter().any(|call| call.starts_with("write") || call == "authorize"));

    let (outcome, target) = load_secured_past(254, Some(33));

    assert_eq!(
        outcome.result,
        Err(LoadError::InsufficientApduLength { available: 33, required: 34, restricted_by: ApduRestriction::Path })
    );

    // The coupler was asked once, by the connection that identified the
    // device, and the check took its answer from there.
    let asked: Vec<&str> = target.path_calls().into_iter().filter(|call| call.starts_with("coupler")).collect();

    assert_eq!(asked, ["coupler 1.2.0 connect", "coupler 1.2.0 read 56", "coupler 1.2.0 disconnect"]);

    // A coupler that passes enough is asked once for the whole load.
    let (outcome, target) = load_secured_past(254, Some(34));
    outcome.result.expect("a coupler passing 34 octets carries it");

    let asked = target.path_calls().iter().filter(|call| call.ends_with(" connect")).count();
    assert_eq!(asked, 1);

    // An interface that sends just enough does not excuse the way behind
    // it.
    let (outcome, _) = load_secured_past(34, Some(15));

    assert_eq!(
        outcome.result,
        Err(LoadError::InsufficientApduLength { available: 15, required: 34, restricted_by: ApduRestriction::Path })
    );
}

/// Credential used to open the download's management connection.
fn download_credential(target: &Fake) -> &str {
    let connect = target.calls.iter().rposition(|call| call == "connect").expect("the download connects");
    &target.calls[connect - 1]
}

/// The calls up to the download's own connection and its credential.
fn reconciliation(target: &Fake) -> Vec<&str> {
    let end = target.calls.iter().rposition(|call| call == "connect").expect("the download connects");
    target.calls[..end - 1].iter().map(String::as_str).collect()
}

#[test]
fn a_plain_device_that_should_stay_plain_needs_no_key() {
    let mut target = secure_target(false, Some(FDSK));
    let outcome = load_secure(false, &mut target, DeviceProgrammingState::default(), &mut NoCallbacks);
    outcome.result.expect("the plain download completes");

    assert_eq!(reconciliation(&target), [
        "credential plain",
        "connect",
        "read Index(0) pid 11",
        "disconnect",
        "credential plain",
        "connect",
        "mode?",
        "disconnect"
    ]);
    assert_eq!(outcome.state.loaded_key, LoadedKey::None);
}

#[test]
fn switching_security_on_tries_the_fdsk_then_writes_the_tool_key() {
    let mut target = secure_target(false, Some(FDSK));
    let outcome = load_secure(true, &mut target, DeviceProgrammingState::default(), &mut NoCallbacks);
    outcome.result.expect("the secured download completes");

    // A device that should be secured skips the plain mode check.
    assert_eq!(reconciliation(&target)[..4], ["credential plain", "connect", "read Index(0) pid 11", "disconnect"]);
    assert_eq!(reconciliation(&target)[4..], [
        "credential key f0",
        "connect",
        "synchronize",
        "mode?",
        "mode on",
        "tool key 70",
        "disconnect"
    ]);
    assert_eq!(download_credential(&target), "credential key 70");
    assert!(target.security_on);
    assert_eq!(outcome.state.loaded_key, LoadedKey::Key(TOOL_KEY.into()));

    // A load of a device already at its address leaves its sending
    // sequence number alone.
    assert_eq!(outcome.state.last_valid_sequence, None);
}

/// The device still has the tool key from before the project got another. The
/// load gets in with that and writes the new one, and nobody is asked.
#[test]
fn a_changed_tool_key_is_written_under_the_one_it_replaces() {
    const REPLACED: [u8; 16] = [0x3C; 16];

    let catalog = catalog("", "");
    let mut configured = secure_device(&catalog, true);
    configured.keys = configured.keys.clone().with_retired_tool_keys(vec![REPLACED.into()]);

    let load = |state| {
        let mut target = secure_target(true, Some(REPLACED));
        let request = LoadRequest {
            device: &configured,
            master_data: &catalog,
            options: DownloadOptions::APPLICATION,
            access_key: None,
            local: Domain::new(Medium::Tp1, None),
            path: &DIRECT,
            ip_routing: false,
            local_address: None,
        };
        let outcome = block_on(load_device(&mut target, &mut NoNetwork, request, state, &mut NoCallbacks));
        outcome.result.expect("the load gets in");
        assert_eq!(outcome.state.loaded_key, LoadedKey::Key(TOOL_KEY.into()));

        let tried = target.calls.iter().filter(|call| call.starts_with("credential key"));
        tried.cloned().collect::<Vec<_>>()
    };

    let known = DeviceProgrammingState {
        serial_number: Some(SERIAL),
        loaded_key: LoadedKey::Key(REPLACED.into()),
        ..Default::default()
    };
    assert!(load(known).iter().all(|tried| !tried.ends_with("f0")), "the record says which one it is");

    // Without a record the old one is tried after all others.
    let tried = load(DeviceProgrammingState::default());
    assert_eq!(tried[..3], ["credential key f0", "credential key 70", "credential key 3c"]);
}

/// A secured load that also gives the device its address, found by its
/// serial number already at that address.
/// 2^37 + 5 milliseconds after 2018-01-05 UTC, the origin of the default
/// sending sequence number.
const PINNED_SEQUENCE: u64 = (1 << 37) + 5;

/// Callbacks that decline everything and pin the clock.
struct PinnedClock;

impl LoadCallbacks for PinnedClock {
    fn now(&mut self) -> std::time::SystemTime {
        std::time::UNIX_EPOCH + Duration::from_secs(1_515_110_400) + Duration::from_millis(PINNED_SEQUENCE)
    }

    async fn access_key(&mut self, _level: u8) -> Option<u32> {
        None
    }

    async fn confirm_full_download(&mut self) -> bool {
        false
    }

    async fn confirm_replacement(&mut self, _previous: [u8; 6], _current: [u8; 6]) -> Replacement {
        Replacement::Declined
    }

    async fn confirm_unexpected_key(&mut self) -> bool {
        false
    }

    async fn unload_conflicting_device(&mut self, _address: IndividualAddress) -> bool {
        false
    }
}

fn load_secure_with_address(target: &mut Fake, state: DeviceProgrammingState) -> LoadOutcome {
    let mut network =
        Network { serials: HashMap::from([(SERIAL, TARGET)]), sync_keys: vec![FDSK], ..Default::default() };
    let options = DownloadOptions::APPLICATION
        | DownloadOptions::INDIVIDUAL_ADDRESS
        | DownloadOptions::SERIAL_NUMBER_AND_ADDRESS_VALID;
    load_secure_with(options, &mut network, true, target, state, &mut PinnedClock)
}

#[test]
fn a_device_to_be_secured_is_not_addressed_through_an_interface_too_short_to_secure_it() {
    // The interface sends just a secured key write, which is not enough
    // for the address session. The device is neither looked for nor
    // connected to.
    let mut network =
        Network { serials: HashMap::from([(SERIAL, TARGET)]), sync_keys: vec![FDSK], ..Default::default() };
    let options = DownloadOptions::APPLICATION
        | DownloadOptions::INDIVIDUAL_ADDRESS
        | DownloadOptions::SERIAL_NUMBER_AND_ADDRESS_VALID;
    let mut target = secure_target(false, Some(FDSK));
    target.interface_apdu = 34;

    let outcome = load_secure_with(options, &mut network, true, &mut target, Default::default(), &mut PinnedClock);
    assert_eq!(
        outcome.result,
        Err(LoadError::InsufficientApduLength {
            available: 34,
            required: 34,
            restricted_by: ApduRestriction::Interface
        })
    );
    assert!(network.calls.is_empty(), "{:?}", network.calls);
    assert!(target.calls.is_empty(), "{:?}", target.calls);

    // One octet more and the device is addressed and secured.
    let mut target = secure_target(false, Some(FDSK));
    target.interface_apdu = 35;
    target.max_apdu = 55;
    load_secure_with_address(&mut target, DeviceProgrammingState::default())
        .result
        .expect("the secured download completes");

    // A device the project does not secure is addressed whatever the
    // interface sends.
    let mut network =
        Network { serials: HashMap::from([(SERIAL, TARGET)]), sync_keys: vec![FDSK], ..Default::default() };
    let mut target = secure_target(false, Some(FDSK));
    target.interface_apdu = 15;

    let outcome = load_secure_with(options, &mut network, false, &mut target, Default::default(), &mut PinnedClock);
    assert!(!matches!(outcome.result, Err(LoadError::InsufficientApduLength { .. })), "{:?}", outcome.result);
}

#[test]
fn a_device_to_be_secured_is_not_loaded_under_a_serial_number_other_devices_share() {
    // The device in programming mode reports a number its manufacturer
    // gave to a whole series.
    const SHARED: [u8; 6] = [0x00, 0x83, 0x12, 0x34, 0x56, 0x78];

    assert!(crate::serials::is_shared(&SHARED));

    let mut network = Network { programming: vec![FACTORY], programming_serial: Some(SHARED), ..Default::default() };
    let mut target = secure_target(false, Some(FDSK));
    let options = DownloadOptions::APPLICATION | DownloadOptions::INDIVIDUAL_ADDRESS;
    let outcome = load_secure_with(options, &mut network, true, &mut target, Default::default(), &mut PinnedClock);

    assert_eq!(outcome.result, Err(LoadError::SerialNumberNotUnique { serial: SHARED }));
    assert!(!network.calls.iter().any(|call| call.starts_with("write")), "{:?}", network.calls);
}

#[test]
fn a_download_records_the_serial_number_the_device_reports_also_one_other_devices_share() {
    // Only the address stage leaves such a number out: it records what a
    // device is found by again.
    const SHARED: [u8; 6] = [0x00, 0x02, 0x00, 0x00, 0x00, 0x01];

    let catalog = catalog("", SERIAL_RESOURCE);
    let configured = device(&catalog);
    let record = |serial: [u8; 6]| {
        let mut target = Fake::new(0x0012);
        target.properties.insert((0, 11), serial.to_vec());

        let request = LoadRequest {
            device: &configured,
            master_data: &catalog,
            options: DownloadOptions::APPLICATION,
            access_key: None,
            local: Domain::new(Medium::Tp1, None),
            path: &DIRECT,
            ip_routing: false,
            local_address: None,
        };
        let outcome = block_on(load_device(&mut target, &mut NoNetwork, request, Default::default(), &mut NoCallbacks));
        outcome.result.expect("the download completes");
        outcome.state.serial_number
    };

    assert_eq!(record(SERIAL), Some(SERIAL));
    assert_eq!(record(SHARED), Some(SHARED));
}

#[test]
fn the_address_stage_replaces_the_recorded_serial_number_by_what_the_device_is_found_by() {
    // The address goes to a device in programming mode that reports a
    // number its manufacturer gave to many devices, where the record
    // names the device that had the address before.
    const SHARED: [u8; 6] = [0x00, 0x02, 0x00, 0x00, 0x00, 0x01];

    assert!(crate::serials::is_shared(&SHARED));

    let catalog = catalog("", &format!("{PROGRAMMING_MODE_RESOURCE}{SERIAL_RESOURCE}"));
    let configured = device(&catalog);
    let record = |reported: Option<[u8; 6]>, answers_memory: bool| {
        let mut network = Network { programming: vec![FACTORY], ..Default::default() };
        let mut target = Fake::new(0x0012);
        target.memory.insert(0x60, 0x81);

        if let Some(serial) = reported {
            target.properties.insert((0, 11), serial.to_vec());
        }

        if !answers_memory {
            target.passes = Some(0);
        }

        let request = LoadRequest {
            device: &configured,
            master_data: &catalog,
            options: DownloadOptions::APPLICATION | DownloadOptions::INDIVIDUAL_ADDRESS,
            access_key: None,
            local: Domain::new(Medium::Tp1, None),
            path: &DIRECT,
            ip_routing: false,
            local_address: None,
        };
        let previous = DeviceProgrammingState { serial_number: Some([0, 0xFA, 0, 0, 0, 1]), ..Default::default() };
        let outcome = block_on(load_device(&mut target, &mut network, request, previous, &mut NoCallbacks));

        assert!(outcome.state.individual_address_loaded);
        assert_eq!(outcome.result.is_ok(), answers_memory, "{:?}", outcome.result);

        outcome.state.serial_number
    };

    // A number of its own is recorded by the address stage already, so a
    // load that fails afterwards keeps it.
    assert_eq!(record(Some(SERIAL), false), Some(SERIAL));

    // A shared number is not what the device is found by: the address
    // stage leaves none, and only a load that completes records what the
    // device reports.
    assert_eq!(record(Some(SHARED), false), None);
    assert_eq!(record(Some(SHARED), true), Some(SHARED));

    // A device that reports none leaves none, whatever was on record.
    assert_eq!(record(None, true), None);
}

#[test]
fn securing_a_device_while_loading_its_address_raises_its_sending_sequence_number() {
    let mut target = secure_target(false, Some(FDSK));
    let outcome = load_secure_with_address(&mut target, DeviceProgrammingState::default());
    outcome.result.expect("the secured download completes");

    let calls = reconciliation(&target);
    let mode = calls.iter().position(|call| *call == "mode on").expect("security is switched on");

    assert_eq!(calls[mode..mode + 3], ["mode on", "tool key 70", "sequence"]);

    // The device sends the default next; the one before it is the last
    // its receivers may have seen.
    assert_eq!(outcome.state.last_valid_sequence, Some(PINNED_SEQUENCE - 1));
}

/// A secured device the project runs plainly is switched off while its
/// address is loaded. It then holds no active tool key, so the download
/// that follows connects plainly, not under the key the address session ran
/// with.
#[test]
fn a_device_switched_off_while_loading_its_address_is_downloaded_plainly() {
    let mut target = secure_target(true, Some(FDSK));
    let mut network =
        Network { serials: HashMap::from([(SERIAL, TARGET)]), sync_keys: vec![FDSK], ..Default::default() };
    let options = DownloadOptions::APPLICATION
        | DownloadOptions::INDIVIDUAL_ADDRESS
        | DownloadOptions::SERIAL_NUMBER_AND_ADDRESS_VALID;
    let outcome = load_secure_with(
        options,
        &mut network,
        false,
        &mut target,
        DeviceProgrammingState::default(),
        &mut NoCallbacks,
    );
    outcome.result.expect("the plain download completes");

    let calls = reconciliation(&target);
    assert_eq!(calls[..2], ["credential key f0", "connect"]);

    let off = calls.iter().position(|call| *call == "mode off").expect("security is switched off");
    assert_eq!(calls[off..off + 3], ["mode off", "tool key f0", "master reset 7"]);
    assert_eq!(download_credential(&target), "credential plain");
    assert_eq!(outcome.state.loaded_key, LoadedKey::None);
}

/// A project keeps the tool key of a device when security is turned off for it.
/// The key does not make the address session secure the device again, whether it
/// is secured or not.
#[test]
fn a_tool_key_alone_does_not_secure_a_device_while_loading_its_address() {
    let catalog = catalog("", "");
    let mut configured = secure_device(&catalog, false);
    configured.keys = ResolvedKeyMaterial::default().with_serial_number(SERIAL).with_fdsk(FDSK).with_tool_key(TOOL_KEY);

    for (on, held) in [(true, TOOL_KEY), (false, FDSK)] {
        let mut target = secure_target(on, Some(held));
        // An interface of short frames is enough for a device that is not
        // secured.
        target.interface_apdu = if on { 254 } else { 15 };

        let mut network =
            Network { serials: HashMap::from([(SERIAL, TARGET)]), sync_keys: vec![held], ..Default::default() };
        let request = LoadRequest {
            device: &configured,
            master_data: &catalog,
            options: DownloadOptions::APPLICATION
                | DownloadOptions::INDIVIDUAL_ADDRESS
                | DownloadOptions::SERIAL_NUMBER_AND_ADDRESS_VALID,
            access_key: None,
            local: Domain::new(Medium::Tp1, None),
            path: &DIRECT,
            ip_routing: false,
            local_address: None,
        };
        let outcome = block_on(load_device(
            &mut target,
            &mut network,
            request,
            DeviceProgrammingState::default(),
            &mut NoCallbacks,
        ));
        outcome.result.expect("the plain download completes");

        assert!(!target.calls.iter().any(|call| call == "mode on"));
        assert!(!target.security_on);
        assert_eq!(download_credential(&target), "credential plain");
        assert_eq!(outcome.state.loaded_key, LoadedKey::None);
    }
}

#[test]
fn a_device_known_to_send_beyond_the_default_keeps_its_sequence_number() {
    let mut target = secure_target(false, Some(FDSK));
    let state = DeviceProgrammingState { last_valid_sequence: Some(0xFFFF_FFFF_FF00), ..Default::default() };
    let outcome = load_secure_with_address(&mut target, state);
    outcome.result.expect("the secured download completes");

    assert!(!target.calls.iter().any(|call| call == "sequence"));
    assert_eq!(outcome.state.last_valid_sequence, Some(0xFFFF_FFFF_FF00));
}

#[test]
fn a_secured_device_under_its_known_key_is_identified_and_checked_under_it() {
    let mut target = secure_target(true, Some(TOOL_KEY));
    let state = DeviceProgrammingState { loaded_key: LoadedKey::Key(TOOL_KEY.into()), ..Default::default() };
    let outcome = load_secure(true, &mut target, state, &mut NoCallbacks);
    outcome.result.expect("the secured download completes");

    // The device answers only under its key, so the plain identification
    // is skipped; already secured under the wanted key, it needs no trials.
    assert_eq!(reconciliation(&target), [
        "credential key 70",
        "connect",
        "synchronize",
        "read Index(0) pid 11",
        "disconnect",
        "credential key 70",
        "connect",
        "synchronize",
        "mode?",
        "disconnect"
    ]);
    assert_eq!(outcome.state.loaded_key, LoadedKey::Key(TOOL_KEY.into()));
}

#[test]
fn a_mode_that_cannot_be_read_ends_the_load_of_a_device_to_be_secured_at_the_first_read() {
    let mut target = secure_target(true, Some(TOOL_KEY));
    target.no_security_object = true;

    let state = DeviceProgrammingState { loaded_key: LoadedKey::Key(TOOL_KEY.into()), ..Default::default() };
    let outcome = load_secure(true, &mut target, state, &mut NoCallbacks);

    assert!(matches!(outcome.result, Err(LoadError::Access(_))), "{:?}", outcome.result);

    // One connection identifies the device and one asks its mode; the mode
    // is not asked again on a connection of its own.
    assert_eq!(target.calls, [
        "credential key 70",
        "connect",
        "synchronize",
        "read Index(0) pid 11",
        "disconnect",
        "credential key 70",
        "connect",
        "synchronize",
        "mode?",
        "disconnect",
    ]);
}

#[test]
fn a_changed_tool_key_is_written_on_the_connection_that_reads_the_mode() {
    let mut target = secure_target(true, Some([0x33; 16]));
    let state = DeviceProgrammingState { loaded_key: LoadedKey::Key([0x33; 16].into()), ..Default::default() };
    let outcome = load_secure(true, &mut target, state, &mut NoCallbacks);
    outcome.result.expect("the secured download completes");

    assert_eq!(reconciliation(&target)[5..], [
        "credential key 33",
        "connect",
        "synchronize",
        "mode?",
        "tool key 70",
        "disconnect"
    ]);
    assert_eq!(outcome.state.loaded_key, LoadedKey::Key(TOOL_KEY.into()));
}

#[test]
fn a_device_answering_no_key_fails_after_trying_each_once() {
    let mut target = secure_target(true, Some([0x99; 16]));
    let outcome = load_secure(true, &mut target, DeviceProgrammingState::default(), &mut NoCallbacks);
    assert_eq!(outcome.result, Err(LoadError::KeyDidNotWork));

    let tried: Vec<&str> =
        target.calls.iter().map(String::as_str).filter(|call| call.starts_with("credential key")).collect();

    assert_eq!(tried, ["credential key f0", "credential key 70"]);
    assert!(!target.calls.iter().any(|call| call.starts_with("write") || call.starts_with("tool key")));
}

/// Test observer that can supply a device certificate and decide whether to accept a
/// replacement.
struct Certified {
    certificate: Option<[u8; 16]>,
    go_on: bool,
    /// Device serial numbers for which the test observer received a certificate
    /// request.
    asked: Vec<[u8; 6]>,
}

impl Certified {
    fn holding(certificate: Option<[u8; 16]>, go_on: bool) -> Self {
        Self { certificate, go_on, asked: Vec::new() }
    }
}

impl LoadCallbacks for Certified {
    fn now(&mut self) -> std::time::SystemTime {
        std::time::UNIX_EPOCH + Duration::from_secs(1_515_110_400) + Duration::from_millis(PINNED_SEQUENCE)
    }

    async fn access_key(&mut self, _level: u8) -> Option<u32> {
        None
    }

    async fn confirm_full_download(&mut self) -> bool {
        false
    }

    async fn confirm_replacement(&mut self, _previous: [u8; 6], _current: [u8; 6]) -> Replacement {
        Replacement::Declined
    }

    async fn confirm_unexpected_key(&mut self) -> bool {
        self.go_on
    }

    async fn device_certificate(&mut self, serial: [u8; 6]) -> Option<[u8; 16]> {
        self.asked.push(serial);
        self.certificate
    }

    async fn unload_conflicting_device(&mut self, _address: IndividualAddress) -> bool {
        false
    }
}

/// Load the fixture device as one to be secured under the project's tool
/// key, by a project that holds no FDSK for it.
fn load_without_an_fdsk(
    options: DownloadOptions,
    network: &mut impl NetworkConfiguration,
    target: &mut Fake,
    state: DeviceProgrammingState,
    callbacks: &mut impl LoadCallbacks,
) -> LoadOutcome {
    let keys = ResolvedKeyMaterial::default().with_serial_number(SERIAL);

    load_under_the_tool_key(keys, options, network, target, state, callbacks)
}

/// The same with what `keys` say of the device besides its tool key.
fn load_under_the_tool_key(
    keys: ResolvedKeyMaterial,
    options: DownloadOptions,
    network: &mut impl NetworkConfiguration,
    target: &mut Fake,
    state: DeviceProgrammingState,
    callbacks: &mut impl LoadCallbacks,
) -> LoadOutcome {
    let catalog = catalog("", "");
    let product = ProductData::from_mtxml_str(
        &PRODUCT.replace("{options}", "").replace("{secure}", r#" IsSecureEnabled="true""#),
    )
    .expect("fixture product parses")
    .bind_master_data(Arc::clone(&catalog))
    .expect("fixture document binds");

    let keys =
        keys.with_tool_key(TOOL_KEY).with_application_security(SecurityConfig::new(Vec::new(), Vec::new(), Vec::new()));
    let configured = Device::new(
        &product,
        InstallationConfiguration::new(IndividualAddress::new(1, 1, 23)),
        &EncodedConfiguration::default(),
        keys,
    )
    .expect("fixture device normalizes");
    let request = LoadRequest {
        device: &configured,
        master_data: &catalog,
        options,
        access_key: None,
        local: Domain::new(Medium::Tp1, None),
        path: &DIRECT,
        ip_routing: false,
        local_address: None,
    };
    block_on(load_device(target, network, request, state, callbacks))
}

#[test]
fn a_device_reset_to_its_factory_state_is_opened_by_the_certificate_the_caller_holds() {
    // The device was loaded under the project's tool key and reset since:
    // it answers its FDSK alone, which the project does not have.
    let reset = || secure_target(false, Some(FDSK));
    let recorded = || DeviceProgrammingState {
        serial_number: Some(SERIAL),
        loaded_key: LoadedKey::Key(TOOL_KEY.into()),
        ..Default::default()
    };
    let application = DownloadOptions::APPLICATION;

    // Nobody has the certificate: no key works, as before.
    let mut nobody = Certified::holding(None, true);
    let outcome = load_without_an_fdsk(application, &mut NoNetwork, &mut reset(), recorded(), &mut nobody);
    assert_eq!(outcome.result, Err(LoadError::KeyDidNotWork));
    assert_eq!(nobody.asked, [SERIAL]);
    assert_eq!(outcome.supplied_fdsk, None);

    // The caller has it. The device answers under it, which is not the
    // key on record, so the caller is asked that too; going on secures
    // the device under the project's key on that same connection.
    let mut target = reset();
    let mut holder = Certified::holding(Some(FDSK), true);
    let outcome = load_without_an_fdsk(application, &mut NoNetwork, &mut target, recorded(), &mut holder);
    outcome.result.expect("the secured download completes");

    assert_eq!(holder.asked, [SERIAL]);
    assert_eq!(outcome.supplied_fdsk, Some(FDSK.into()));
    assert_eq!(outcome.state.loaded_key, LoadedKey::Key(TOOL_KEY.into()));

    let opened = target.calls.iter().rposition(|call| call == "credential key f0").expect("the FDSK is tried");
    assert_eq!(target.calls[opened..opened + 6], [
        "credential key f0",
        "connect",
        "synchronize",
        "mode?",
        "mode on",
        "tool key 70"
    ]);

    // The certificate is the device's whatever comes of the load: a
    // caller who then declines to go on has still learnt it.
    let mut declining = Certified::holding(Some(FDSK), false);
    let outcome = load_without_an_fdsk(application, &mut NoNetwork, &mut reset(), recorded(), &mut declining);
    assert_eq!(outcome.result, Err(LoadError::UnexpectedKeyDeclined));
    assert_eq!(outcome.supplied_fdsk, Some(FDSK.into()));

    // A wrong certificate opens nothing and is not reported back.
    let mut wrong = Certified::holding(Some([0x11; 16]), true);
    let outcome = load_without_an_fdsk(application, &mut NoNetwork, &mut reset(), recorded(), &mut wrong);
    assert_eq!(outcome.result, Err(LoadError::KeyDidNotWork));
    assert_eq!(outcome.supplied_fdsk, None);

    // A device that answers the key on record is not asked about.
    let mut unasked = Certified::holding(Some(FDSK), true);
    let mut loaded = secure_target(true, Some(TOOL_KEY));
    load_without_an_fdsk(application, &mut NoNetwork, &mut loaded, recorded(), &mut unasked)
        .result
        .expect("the secured download completes");

    assert!(unasked.asked.is_empty());
}

#[test]
fn a_new_device_without_a_certificate_on_file_is_addressed_under_the_one_the_caller_holds() {
    let options = DownloadOptions::APPLICATION
        | DownloadOptions::INDIVIDUAL_ADDRESS
        | DownloadOptions::SERIAL_NUMBER_AND_ADDRESS_VALID;
    let network =
        || Network { serials: HashMap::from([(SERIAL, TARGET)]), sync_keys: vec![FDSK], ..Default::default() };

    // Fresh from the factory, with nothing on record but what the project
    // configures.
    let mut nobody = Certified::holding(None, true);
    let outcome = load_without_an_fdsk(
        options,
        &mut network(),
        &mut secure_target(false, Some(FDSK)),
        Default::default(),
        &mut nobody,
    );

    assert_eq!(outcome.result, Err(LoadError::KeyDidNotWork));
    assert_eq!(nobody.asked, [SERIAL]);

    let mut target = secure_target(false, Some(FDSK));
    let mut holder = Certified::holding(Some(FDSK), true);
    let outcome = load_without_an_fdsk(options, &mut network(), &mut target, Default::default(), &mut holder);
    outcome.result.expect("the secured download completes");

    assert_eq!(holder.asked, [SERIAL]);
    assert_eq!(outcome.supplied_fdsk, Some(FDSK.into()));

    // The address session ran under the FDSK and left the project's key.
    assert_eq!(outcome.state.loaded_key, LoadedKey::Key(TOOL_KEY.into()));
    assert!(target.calls.contains(&"tool key 70".to_owned()), "{:?}", target.calls);
}

/// A project knows a device by its tool key alone where it was planned, but
/// never loaded. The device says its serial number, found by its programming
/// button or at its address, and that finds the certificate.
#[test]
fn a_device_whose_serial_number_is_unknown_is_secured_by_the_number_it_reports() {
    let application = DownloadOptions::APPLICATION;

    for options in [application, application | DownloadOptions::INDIVIDUAL_ADDRESS] {
        let mut network = Network {
            programming: vec![FACTORY],
            programming_serial: Some(SERIAL),
            sync_keys: vec![FDSK],
            ..Default::default()
        };
        let mut target = secure_target(false, Some(FDSK));
        let mut holder = Certified::holding(Some(FDSK), true);
        let outcome = load_under_the_tool_key(
            ResolvedKeyMaterial::default(),
            options,
            &mut network,
            &mut target,
            Default::default(),
            &mut holder,
        );
        outcome.result.expect("the secured download completes");

        assert_eq!(holder.asked, [SERIAL]);
        assert_eq!(outcome.state.serial_number, Some(SERIAL));
        assert_eq!(outcome.state.loaded_key, LoadedKey::Key(TOOL_KEY.into()));
    }
}

#[test]
fn switching_security_off_resets_the_device_to_its_fdsk_and_reloads_in_full() {
    let mut target = secure_target(true, Some(TOOL_KEY));
    let state = DeviceProgrammingState { loaded_key: LoadedKey::Key(TOOL_KEY.into()), ..Default::default() };
    let outcome = load_secure(false, &mut target, state, &mut NoCallbacks);
    outcome.result.expect("the plain download completes");

    assert_eq!(reconciliation(&target)[10..], [
        "credential key 70",
        "connect",
        "synchronize",
        "mode?",
        "master reset 7",
        "disconnect",
        "credential key f0",
        "connect",
        "synchronize",
        "mode off",
        "tool key f0",
        "disconnect",
    ]);
    assert_eq!(download_credential(&target), "credential plain");
    assert!(!target.security_on);
    assert_eq!(outcome.state.loaded_key, LoadedKey::None);
}

#[test]
fn a_replaced_device_that_is_to_be_secured_is_programmed_only_when_the_caller_agrees() {
    let replaced = || DeviceProgrammingState { serial_number: Some([0, 0xFA, 0, 0, 0, 1]), ..Default::default() };
    let mut target = secure_target(false, Some(FDSK));
    let outcome = load_secure(true, &mut target, replaced(), &mut NoCallbacks);

    assert_eq!(
        outcome.result,
        Err(LoadError::ReplacementDeclined { previous: [0, 0xFA, 0, 0, 0, 1], current: SERIAL })
    );
    assert!(!target.calls.iter().any(|call| call.starts_with("write")));

    // A device that is to run plainly gets none of the project's keys, so
    // no one is asked: it is taken as the device it reports to be.
    let mut target = secure_target(false, Some(FDSK));
    let outcome = load_secure(false, &mut target, replaced(), &mut NoCallbacks);
    outcome.result.expect("the replacement is loaded");

    assert_eq!(outcome.state.serial_number, Some(SERIAL));
}

/// The replacement's own FDSK and the tool key its caller gives it.
const REPLACEMENT_FDSK: [u8; 16] = [0x5A; 16];
const REPLACEMENT_TOOL_KEY: [u8; 16] = [0x7E; 16];
/// The device the project loaded before.
const PREDECESSOR: [u8; 6] = [0, 0xFA, 0, 0, 0, 1];

/// Callbacks that accept a replacement with a new tool key and hold
/// `certificate` for it, noting what they are asked in turn.
struct Replacing {
    certificate: Option<[u8; 16]>,
    asked: Vec<String>,
}

impl LoadCallbacks for Replacing {
    fn now(&mut self) -> std::time::SystemTime {
        std::time::UNIX_EPOCH + Duration::from_secs(1_515_110_400) + Duration::from_millis(PINNED_SEQUENCE)
    }

    async fn access_key(&mut self, _level: u8) -> Option<u32> {
        None
    }

    async fn confirm_full_download(&mut self) -> bool {
        false
    }

    async fn confirm_replacement(&mut self, previous: [u8; 6], current: [u8; 6]) -> Replacement {
        self.asked.push(format!("replacement {previous:02x?} -> {current:02x?}"));
        Replacement::Accepted { tool_key: Some(REPLACEMENT_TOOL_KEY) }
    }

    async fn confirm_unexpected_key(&mut self) -> bool {
        self.asked.push("unexpected key".into());
        false
    }

    async fn device_certificate(&mut self, serial: [u8; 6]) -> Option<[u8; 16]> {
        self.asked.push(format!("certificate {serial:02x?}"));
        self.certificate
    }

    async fn unload_conflicting_device(&mut self, _address: IndividualAddress) -> bool {
        false
    }
}

/// The record of the predecessor: loaded in full, under no key the load
/// knows.
fn predecessor() -> DeviceProgrammingState {
    DeviceProgrammingState {
        serial_number: Some(PREDECESSOR),
        individual_address_loaded: true,
        medium_config_loaded: true,
        application_program_loaded: true,
        parameters_loaded: true,
        communication_part_loaded: true,
        ..Default::default()
    }
}

#[test]
fn an_accepted_replacement_is_opened_by_its_own_certificate_and_given_the_new_tool_key() {
    let questions = [format!("replacement {PREDECESSOR:02x?} -> {SERIAL:02x?}"), format!("certificate {SERIAL:02x?}")];

    // Found at its address by the application download.
    let mut target = secure_target(false, Some(REPLACEMENT_FDSK));
    target.fdsk = Some(REPLACEMENT_FDSK);

    let mut callbacks = Replacing { certificate: Some(REPLACEMENT_FDSK), asked: Vec::new() };
    let outcome = load_secure(true, &mut target, predecessor(), &mut callbacks);
    outcome.result.expect("the replacement is loaded");

    assert_eq!(callbacks.asked, questions);

    // The predecessor's FDSK and the project's old tool key are never
    // tried: the first key is the certificate's.
    let keys: Vec<_> = target.calls.iter().filter(|call| call.starts_with("credential key")).collect();

    assert_eq!(keys.first().map(|call| call.as_str()), Some("credential key 5a"), "{keys:?}");
    assert!(!keys.iter().any(|call| *call == "credential key f0" || *call == "credential key 70"), "{keys:?}");
    assert!(target.calls.contains(&"tool key 7e".to_owned()), "{:?}", target.calls);
    assert_eq!(outcome.state.loaded_key, LoadedKey::Key(REPLACEMENT_TOOL_KEY.into()));
    assert_eq!(outcome.state.serial_number, Some(SERIAL));
    assert_eq!(outcome.supplied_fdsk, Some(REPLACEMENT_FDSK.into()));

    // Found in programming mode by the address download.
    let mut network = Network {
        programming: vec![FACTORY],
        programming_serial: Some(SERIAL),
        serials: HashMap::from([(SERIAL, FACTORY)]),
        sync_keys: vec![REPLACEMENT_FDSK],
        ..Default::default()
    };
    let mut target = secure_target(false, Some(REPLACEMENT_FDSK));
    target.fdsk = Some(REPLACEMENT_FDSK);

    let mut callbacks = Replacing { certificate: Some(REPLACEMENT_FDSK), asked: Vec::new() };
    let options = DownloadOptions::APPLICATION | DownloadOptions::INDIVIDUAL_ADDRESS;
    let outcome = load_secure_with(options, &mut network, true, &mut target, predecessor(), &mut callbacks);
    outcome.result.expect("the replacement is addressed and loaded");

    assert_eq!(callbacks.asked, questions);

    let synchronised: Vec<_> = network.calls.iter().filter(|call| call.starts_with("sync key")).collect();

    assert_eq!(synchronised, ["sync key 5a"]);
    assert!(target.calls.contains(&"tool key 7e".to_owned()), "{:?}", target.calls);
    assert_eq!(outcome.state.loaded_key, LoadedKey::Key(REPLACEMENT_TOOL_KEY.into()));
    assert_eq!(outcome.supplied_fdsk, Some(REPLACEMENT_FDSK.into()));
}

#[test]
fn a_replacement_without_a_certificate_stops_before_any_key_is_tried() {
    let mut target = secure_target(false, Some(REPLACEMENT_FDSK));
    let mut callbacks = Replacing { certificate: None, asked: Vec::new() };
    let outcome = load_secure(true, &mut target, predecessor(), &mut callbacks);

    assert_eq!(outcome.result, Err(LoadError::DeviceCertificateMissing { serial: SERIAL }));
    assert!(!target.calls.iter().any(|call| call.starts_with("credential key")), "{:?}", target.calls);

    // What was recorded of the predecessor is forgotten all the same: the
    // caller accepted the replacement.
    assert_eq!(outcome.state.serial_number, Some(SERIAL));
    assert!(!outcome.state.application_program_loaded);
}

/// What a device reports that will repeat sequence numbers.
fn behind() -> AccessError {
    AccessError::new(AccessErrorKind::SequenceNumberBehind { serial: SERIAL, reported: 100 }, "behind")
}

/// A device behind its sequence number has shown that it holds the key: no
/// other key is tried, nothing is written, and the caller learns the number.
#[test]
fn a_device_behind_its_sequence_number_ends_the_load_at_its_first_answer() {
    // At its address, under the key the last load left and under the FDSK.
    for (key, state) in [(TOOL_KEY, left_under(TOOL_KEY)), (FDSK, DeviceProgrammingState::default())] {
        let mut target = secure_target(true, Some(key));
        target.behind = true;

        let outcome = load_secure(true, &mut target, state, &mut NoCallbacks);
        let error = outcome.result.expect_err("the number is behind");

        assert_eq!(error.sequence_number_behind(), Some((SERIAL, 100)));
        assert_eq!(target.calls.iter().filter(|call| *call == "synchronize").count(), 1);
        assert!(writes(&target).is_empty());
        assert!(!target.open, "the connection is closed");
    }

    // Found by its serial number, to be given its address.
    let mut network = Network {
        serials: HashMap::from([(SERIAL, TARGET)]),
        sync_keys: vec![FDSK],
        behind: true,
        ..Default::default()
    };
    let options = DownloadOptions::INDIVIDUAL_ADDRESS | DownloadOptions::SERIAL_NUMBER_AND_ADDRESS_VALID;
    let state = DeviceProgrammingState { serial_number: Some(SERIAL), ..Default::default() };
    let mut target = secure_target(false, Some(FDSK));

    let outcome = load_secure_with(options, &mut network, true, &mut target, state, &mut NoCallbacks);
    let error = outcome.result.expect_err("the number is behind");

    assert_eq!(error.sequence_number_behind(), Some((SERIAL, 100)));
    assert!(!network.calls.iter().any(|call| call.starts_with("write")), "{:?}", network.calls);

    // Any other failure is no question of the sequence number.
    assert_eq!(LoadError::KeyDidNotWork.sequence_number_behind(), None);
}

/// Callbacks that answer whether a load goes on with a device under an
/// unexpected key, counting the questions, and decline everything else.
struct UnexpectedKey {
    accept: bool,
    asked: usize,
}

impl UnexpectedKey {
    fn answering(accept: bool) -> Self {
        Self { accept, asked: 0 }
    }
}

impl LoadCallbacks for UnexpectedKey {
    async fn access_key(&mut self, _level: u8) -> Option<u32> {
        None
    }

    async fn confirm_full_download(&mut self) -> bool {
        false
    }

    async fn confirm_replacement(&mut self, _previous: [u8; 6], _current: [u8; 6]) -> Replacement {
        Replacement::Declined
    }

    async fn confirm_unexpected_key(&mut self) -> bool {
        self.asked += 1;
        self.accept
    }

    async fn unload_conflicting_device(&mut self, _address: IndividualAddress) -> bool {
        false
    }
}

/// The record of a device the last load left under `key`.
fn left_under(key: [u8; 16]) -> DeviceProgrammingState {
    DeviceProgrammingState { serial_number: Some(SERIAL), loaded_key: LoadedKey::Key(key.into()), ..Default::default() }
}

fn writes(target: &Fake) -> Vec<&str> {
    target
        .calls
        .iter()
        .map(String::as_str)
        .filter(|call| call.starts_with("mode o") || call.starts_with("tool key") || call.starts_with("write"))
        .collect()
}

/// A device reset to its factory state since the project loaded its tool
/// key answers under its FDSK only.
#[test]
fn a_device_answering_under_another_key_than_recorded_stops_a_load_that_is_not_confirmed() {
    let mut target = secure_target(false, Some(FDSK));
    let mut callbacks = UnexpectedKey::answering(false);
    let outcome = load_secure(true, &mut target, left_under(TOOL_KEY), &mut callbacks);
    assert_eq!(outcome.result, Err(LoadError::UnexpectedKeyDeclined));
    assert_eq!(callbacks.asked, 1);

    // The question comes once the mode is read; nothing is written and the
    // connection is closed.
    let trial = target.calls.iter().rposition(|call| call == "credential key f0").expect("the FDSK is tried");
    assert_eq!(target.calls[trial..], ["credential key f0", "connect", "synchronize", "mode?", "disconnect"]);
    assert!(writes(&target).is_empty());

    // Before that the recorded key got no answer twice, at the
    // identification and as the first key tried. The device is not
    // identified plainly in between.
    let unanswered = ["credential key 70", "connect", "synchronize", "disconnect"];
    assert_eq!(target.calls[..trial], [unanswered, unanswered].concat());

    // The record still names the key the project loaded.
    assert_eq!(outcome.state.loaded_key, LoadedKey::Key(TOOL_KEY.into()));
}

#[test]
fn a_confirmed_load_of_a_device_under_another_key_installs_the_projects_tool_key() {
    let mut target = secure_target(false, Some(FDSK));
    let mut callbacks = UnexpectedKey::answering(true);
    let outcome = load_secure(true, &mut target, left_under(TOOL_KEY), &mut callbacks);
    outcome.result.expect("the confirmed download completes");

    assert_eq!(callbacks.asked, 1);

    let calls = reconciliation(&target);
    let trial = calls.iter().rposition(|call| *call == "credential key f0").expect("the FDSK is tried");

    assert_eq!(calls[trial..], [
        "credential key f0",
        "connect",
        "synchronize",
        "mode?",
        "mode on",
        "tool key 70",
        "disconnect"
    ]);
    assert_eq!(download_credential(&target), "credential key 70");
    assert_eq!(outcome.state.loaded_key, LoadedKey::Key(TOOL_KEY.into()));

    // What such a device holds is unknown, so a partial download of it
    // becomes a full one.
    let mut target = secure_target(false, Some(FDSK));
    let outcome = load_secure_with(
        DownloadOptions::parameters(),
        &mut NoNetwork,
        true,
        &mut target,
        left_under(TOOL_KEY),
        &mut UnexpectedKey::answering(true),
    );
    outcome.result.expect("the confirmed download completes");

    assert!(outcome.state.application_program_loaded && outcome.state.communication_part_loaded);
}

/// Another copy of the project may have loaded the tool key this one is
/// about to load. The device then holds the wanted key, and it is written
/// all the same.
#[test]
fn the_projects_tool_key_is_written_even_into_a_device_that_unexpectedly_holds_it() {
    const OLD_KEY: [u8; 16] = [0x55; 16];

    let mut target = secure_target(true, Some(TOOL_KEY));
    let mut callbacks = UnexpectedKey::answering(true);
    let outcome = load_secure(true, &mut target, left_under(OLD_KEY), &mut callbacks);
    outcome.result.expect("the confirmed download completes");

    assert_eq!(callbacks.asked, 1);
    assert_eq!(writes(&target)[..1], ["tool key 70"]);

    // Without the record of another key, the same device needs no write
    // and no question.
    let mut target = secure_target(true, Some(TOOL_KEY));
    let mut callbacks = UnexpectedKey::answering(true);

    let state = DeviceProgrammingState { serial_number: Some(SERIAL), ..Default::default() };
    load_secure(true, &mut target, state, &mut callbacks).result.expect("the download completes");

    assert_eq!(callbacks.asked, 0);
    assert!(!writes(&target).contains(&"tool key 70"));
}

/// A project that runs the device plainly holds no tool key to replace an
/// unexpected one with, so even a confirmed load stops.
#[test]
fn a_confirmed_load_without_a_tool_key_to_install_stops() {
    let mut target = secure_target(true, Some(FDSK));
    let mut callbacks = UnexpectedKey::answering(true);
    let outcome = load_secure(false, &mut target, left_under(TOOL_KEY), &mut callbacks);

    assert!(matches!(outcome.result, Err(LoadError::Security(_))), "{:?}", outcome.result);
    assert_eq!(callbacks.asked, 1);
    assert!(writes(&target).is_empty());
    assert!(!target.calls.iter().any(|call| call.starts_with("master reset")));
}

/// The same question while the device gets its address: it synchronises
/// by its serial number under its FDSK, not under the recorded key.
#[test]
fn a_device_synchronising_under_another_key_than_recorded_is_addressed_only_when_confirmed() {
    let run = |accept: bool, state: DeviceProgrammingState| {
        let mut target = secure_target(false, Some(FDSK));
        let mut network =
            Network { serials: HashMap::from([(SERIAL, FACTORY)]), sync_keys: vec![FDSK], ..Default::default() };
        let options = DownloadOptions::APPLICATION
            | DownloadOptions::INDIVIDUAL_ADDRESS
            | DownloadOptions::SERIAL_NUMBER_AND_ADDRESS_VALID;
        let mut callbacks = UnexpectedKey::answering(accept);
        let outcome = load_secure_with(options, &mut network, true, &mut target, state, &mut callbacks);
        (outcome, network.calls, target, callbacks.asked)
    };

    let (outcome, network, target, asked) = run(false, left_under(TOOL_KEY));

    assert_eq!(outcome.result, Err(LoadError::UnexpectedKeyDeclined));
    assert_eq!(asked, 1);

    // Both keys were tried; the device keeps its address and its key.
    assert_eq!(network.iter().filter(|call| call.starts_with("sync key")).count(), 2, "{network:?}");
    assert!(!network.iter().any(|call| call.starts_with("write")), "{network:?}");
    assert!(writes(&target).is_empty());

    let (outcome, network, target, asked) = run(true, left_under(TOOL_KEY));
    outcome.result.expect("the confirmed download completes");

    assert_eq!(asked, 1);
    assert!(network.iter().any(|call| call.starts_with("write")), "{network:?}");
    assert!(writes(&target).contains(&"tool key 70"));
    assert_eq!(outcome.state.loaded_key, LoadedKey::Key(TOOL_KEY.into()));

    // A device fresh from the factory has no recorded key to differ from,
    // and a key recorded for another device says nothing about this one.
    let fresh = DeviceProgrammingState::default();
    let (outcome, _, _, asked) = run(false, fresh);
    outcome.result.expect("the download completes");

    assert_eq!(asked, 0);
}

// ------------------------------------------------------------------------
// Individual address programming
// ------------------------------------------------------------------------

/// A bus of devices by address, some in programming mode, some known by
/// serial number.
#[derive(Default)]
struct Network {
    programming: Vec<IndividualAddress>,
    present: Vec<IndividualAddress>,
    serials: HashMap<[u8; 6], IndividualAddress>,
    /// The serial number the devices in programming mode report.
    programming_serial: Option<[u8; 6]>,
    /// The domain the devices in programming mode report with their
    /// address, scan by scan; later scans repeat the last.
    programming_domains: Vec<Option<OpenMediumDomainAddress>>,
    /// The keys a system-broadcast synchronisation succeeds under.
    sync_keys: Vec<[u8; 16]>,
    /// The devices hold their keys but are behind their sequence numbers.
    behind: bool,
    /// The next sending sequence number of each secure peer that answers.
    sequences: HashMap<IndividualAddress, u64>,
    calls: Vec<String>,
    /// The form of each broadcast whose form the load chooses, with the SBC
    /// flag of a synchronisation.
    forms: Vec<(&'static str, crate::path::BroadcastForm, Option<bool>)>,
    /// The tool's own interface, where it offers local management.
    local: Option<crate::access::LocalInterface>,
    /// Whether the interface is in programming mode.
    local_programming: bool,
    /// The interface's RF domain.
    local_domain: Option<[u8; 6]>,
    /// Whether the interface refuses every local write.
    local_refuses: bool,
}

impl NetworkConfiguration for Network {
    async fn open_path(&mut self, path: &OpenedPath) -> AccessResult<()> {
        let actions: Vec<String> =
            path.couplers.iter().map(|opened| format!("{} {:?}", opened.coupler.address, opened.action)).collect();
        self.calls.push(format!("open {}", actions.join(", ")));

        Ok(())
    }

    async fn close_for_system_broadcast(&mut self, coupler: IndividualAddress) -> AccessResult<()> {
        self.calls.push(format!("close system broadcast {coupler}"));
        Ok(())
    }

    async fn close_path(&mut self) -> AccessResult<()> {
        self.calls.push("close".into());
        Ok(())
    }

    async fn programming_mode_devices(
        &mut self,
        scan: ProgrammingModeScan,
        _wait_ms: u32,
        form: crate::path::BroadcastForm,
    ) -> AccessResult<Vec<ProgrammingModeDevice>> {
        let (serial, domain) = match scan {
            ProgrammingModeScan::Address => {
                self.calls.push("scan".into());
                (None, None)
            }
            ProgrammingModeScan::Serial => {
                self.calls.push("serial scan".into());
                self.forms.push(("serial scan", form, None));

                // Without a serial number to report, no device answers.
                let Some(serial) = self.programming_serial else { return Ok(Vec::new()) };

                (Some(serial), None)
            }
            ProgrammingModeScan::Domain => {
                self.calls.push("domain scan".into());
                self.forms.push(("domain scan", form, None));

                let domain = if self.programming_domains.len() > 1 {
                    self.programming_domains.remove(0)
                } else {
                    self.programming_domains.first().copied().flatten()
                };

                (None, domain)
            }
        };

        Ok(self.programming.iter().map(|address| ProgrammingModeDevice { address: *address, serial, domain }).collect())
    }

    async fn is_present(&mut self, address: IndividualAddress) -> AccessResult<bool> {
        self.calls.push(format!("present {address}"));

        // The device being loaded answers once it has the address.
        Ok(self.present.contains(&address)
            || self.programming.contains(&address)
            || self.serials.values().any(|current| *current == address))
    }

    async fn address_of_serial(&mut self, serial: [u8; 6]) -> AccessResult<Option<IndividualAddress>> {
        self.calls.push("serial?".into());
        Ok(self.serials.get(&serial).copied())
    }

    async fn write_address(&mut self, address: IndividualAddress) -> AccessResult<()> {
        self.calls.push(format!("write {address}"));

        for programming in &mut self.programming {
            *programming = address;
        }

        Ok(())
    }

    async fn write_domain(&mut self, domain: OpenMediumDomainAddress) -> AccessResult<()> {
        self.calls.push(format!("write domain {domain:?}"));
        Ok(())
    }

    async fn synchronize_by_serial(
        &mut self,
        _serial: [u8; 6],
        _current: IndividualAddress,
        key: [u8; 16],
        system_broadcast: bool,
        form: crate::path::BroadcastForm,
    ) -> AccessResult<()> {
        self.calls.push(format!("sync key {:02x}", key[0]));
        self.forms.push(("sync", form, Some(system_broadcast)));

        if self.sync_keys.contains(&key) {
            if self.behind { Err(behind()) } else { Ok(()) }
        } else {
            Err(AccessError::new(AccessErrorKind::NoSecureResponse, "no answer"))
        }
    }

    async fn write_address_by_serial(
        &mut self,
        serial: [u8; 6],
        address: IndividualAddress,
        key: Option<[u8; 16]>,
    ) -> AccessResult<()> {
        match key {
            Some(key) => self.calls.push(format!("write {address} by serial key {:02x}", key[0])),
            None => self.calls.push(format!("write {address} by serial")),
        }

        self.serials.insert(serial, address);

        for programming in &mut self.programming {
            *programming = address;
        }

        Ok(())
    }

    async fn write_domain_by_serial(
        &mut self,
        _serial: [u8; 6],
        domain: crate::access::SerialDomainAddress,
        key: Option<[u8; 16]>,
        form: crate::path::BroadcastForm,
    ) -> AccessResult<()> {
        self.forms.push(("domain by serial", form, None));

        let mut octets = vec![0; domain.encoded_len()];
        domain.write(&mut octets);

        match key {
            Some(key) => self.calls.push(format!("domain {octets:02x?} by serial key {:02x}", key[0])),
            None => self.calls.push(format!("domain {octets:02x?} by serial")),
        }

        Ok(())
    }

    async fn restart_device(&mut self, address: IndividualAddress) -> AccessResult<()> {
        self.calls.push(format!("restart {address}"));

        // A restart ends programming mode.
        self.programming.retain(|programming| *programming != address);

        Ok(())
    }

    async fn read_sequence_number(
        &mut self,
        peer: IndividualAddress,
        key: [u8; 16],
        _serial: Option<[u8; 6]>,
    ) -> AccessResult<u64> {
        self.calls.push(format!("sequence {peer} key {:02x}", key[0]));
        self.sequences.get(&peer).copied().ok_or_else(|| unavailable(format!("{peer}")))
    }

    fn local_interface(&self) -> Option<crate::access::LocalInterface> {
        self.local
    }

    async fn local_programming_mode(&mut self) -> AccessResult<bool> {
        self.calls.push("local programming mode?".into());
        Ok(self.local_programming)
    }

    async fn write_local_programming_mode(&mut self, on: bool) -> AccessResult<()> {
        self.calls.push(format!("local programming mode {}", if on { "on" } else { "off" }));

        if self.local_refuses {
            return Err(unavailable("the programming mode".into()));
        }

        self.local_programming = on;

        Ok(())
    }

    async fn local_rf_domain(&mut self) -> AccessResult<Option<[u8; 6]>> {
        self.calls.push("local domain?".into());
        Ok(self.local_domain)
    }

    async fn write_local_address(&mut self, address: IndividualAddress) -> AccessResult<()> {
        self.calls.push(format!("local address {address}"));

        if self.local_refuses {
            return Err(unavailable("the address".into()));
        }

        if let Some(local) = &mut self.local {
            local.address = address;
        }

        Ok(())
    }

    async fn write_local_rf_domain(&mut self, domain: [u8; 6]) -> AccessResult<()> {
        self.calls.push(format!("local domain {domain:02x?}"));

        if self.local_refuses {
            return Err(unavailable("the domain".into()));
        }

        self.local_domain = Some(domain);

        Ok(())
    }
}

/// BCU 1 programming mode: bit 0 of the system status at 60h.
const PROGRAMMING_MODE_RESOURCE: &str = r#"<Resource Name="ProgrammingMode" Access="remote">
  <Location AddressSpace="StandardMemory" StartAddress="96"/>
  <ResourceType Length="1" Flavour="ProgrammingMode_Bcu1"/><AccessRights Read="Runtime" Write="Configuration"/></Resource>"#;

const TARGET: IndividualAddress = IndividualAddress::new(1, 1, 23);
const FACTORY: IndividualAddress = IndividualAddress::new(15, 15, 255);

fn load_network(
    network: &mut Network,
    target: &mut Fake,
    options: DownloadOptions,
    state: DeviceProgrammingState,
) -> LoadOutcome {
    load_network_with(network, target, options, state, &mut NoCallbacks)
}

fn load_network_with(
    network: &mut Network,
    target: &mut Fake,
    options: DownloadOptions,
    state: DeviceProgrammingState,
    callbacks: &mut impl LoadCallbacks,
) -> LoadOutcome {
    let catalog = catalog("", PROGRAMMING_MODE_RESOURCE);
    let configured = device(&catalog);
    let request = LoadRequest {
        device: &configured,
        master_data: &catalog,
        options,
        access_key: None,
        local: Domain::new(Medium::Tp1, None),
        path: &DIRECT,
        ip_routing: false,
        local_address: None,
    };
    block_on(load_device(target, network, request, state, callbacks))
}

#[test]
fn a_device_in_programming_mode_gets_its_address_and_leaves_programming_mode() {
    let mut network = Network { programming: vec![FACTORY], ..Default::default() };
    let mut target = Fake::new(0x0012);

    // Programming mode on, with even parity in bit 7.
    target.memory.insert(0x60, 0x81);

    let options = DownloadOptions::APPLICATION | DownloadOptions::INDIVIDUAL_ADDRESS;
    let outcome = load_network(&mut network, &mut target, options, DeviceProgrammingState::default());
    outcome.result.expect("the address and application load");

    // The address is checked before the button is
    // awaited, and written without reading it back; a restart then ends
    // programming mode and the device is awaited at its new address.
    assert_eq!(network.calls, ["present 1.1.23", "scan", "write 1.1.23", "present 1.1.23"]);
    assert_eq!(target.calls, [
        "credential plain",
        "connect",
        "restart",
        "disconnect",
        "credential plain",
        "connect",
        "write 0x100 01020304",
        "disconnect"
    ]);
    assert!(outcome.state.individual_address_loaded);
}

#[test]
fn a_device_of_a_mask_without_a_profile_still_gets_its_address() {
    let mut network = Network { programming: vec![FACTORY], ..Default::default() };

    // The fixture Master Data knows mask 0012 only.
    let mut target = Fake::new(0x0701);

    // The whole network configuration, as a tool asks for it.
    let options = DownloadOptions::APPLICATION | DownloadOptions::NETWORK_CONFIGURATION;
    let outcome = load_network(&mut network, &mut target, options, DeviceProgrammingState::default());

    // The address stage needs nothing of the mask: the device is
    // restarted and awaited. The application stage is the one that stops.
    assert!(matches!(outcome.result, Err(LoadError::Profile { ref mask, .. }) if mask == "MV-0701"));
    assert_eq!(network.calls, ["present 1.1.23", "scan", "write 1.1.23", "present 1.1.23"]);
    assert_eq!(target.calls, [
        "credential plain",
        "connect",
        "restart",
        "disconnect",
        "credential plain",
        "connect",
        "disconnect"
    ]);
    assert!(outcome.state.individual_address_loaded);
    assert!(outcome.state.medium_config_loaded);
    assert!(!outcome.state.application_program_loaded);
}

#[test]
fn a_network_load_of_a_device_without_a_domain_loads_only_its_address() {
    let mut network = Network { programming: vec![FACTORY], ..Default::default() };
    let mut target = Fake::new(0x0012);
    target.memory.insert(0x60, 0x81);

    let options = DownloadOptions::APPLICATION | DownloadOptions::NETWORK_CONFIGURATION;
    let outcome = load_network(&mut network, &mut target, options, DeviceProgrammingState::default());
    outcome.result.expect("a twisted-pair line has no domain address to load");

    assert_eq!(network.calls, ["present 1.1.23", "scan", "write 1.1.23", "present 1.1.23"]);
    assert!(outcome.state.individual_address_loaded);
}

#[test]
fn the_address_session_is_authorized_with_the_projects_access_key() {
    let catalog = catalog(r#"<Feature Name="AuthorizeLevels" Value="3" />"#, PROGRAMMING_MODE_RESOURCE);
    let configured = device(&catalog);

    let mut network = Network { programming: vec![FACTORY], ..Default::default() };
    let mut target = Fake::new(0x0012);
    target.memory.insert(0x60, 0x81);
    target.keys.insert(0x1122_3344, 0);

    let request = LoadRequest {
        device: &configured,
        master_data: &catalog,
        options: DownloadOptions::individual_address(),
        access_key: Some(0x1122_3344),
        local: Domain::new(Medium::Tp1, None),
        path: &DIRECT,
        ip_routing: false,
        local_address: None,
    };
    let outcome = block_on(load_device(&mut target, &mut network, request, Default::default(), &mut NoCallbacks));
    outcome.result.expect("the address loads");

    // A device without security has no security to set up, and its
    // session asks for the access level all the same.
    let asked: Vec<&String> = target.calls.iter().filter(|call| call.starts_with("authorize")).collect();

    assert_eq!(asked, ["authorize 11223344"]);
}

#[test]
fn a_download_of_the_medium_configuration_alone_addresses_nothing() {
    // The device answers at its address, as one that is in operation.
    let mut network = Network { present: vec![TARGET], ..Default::default() };
    let outcome = load_network(
        &mut network,
        &mut Fake::new(0x0012),
        DownloadOptions::MEDIUM_CONFIGURATION,
        DeviceProgrammingState::default(),
    );
    outcome.result.expect("the device is loaded where it is");

    assert_eq!(network.calls, [] as [&str; 0]);
}

#[test]
fn an_ambiguous_programming_mode_names_the_addresses_that_answered() {
    let sensor = IndividualAddress::new(1, 1, 9);
    let error = LoadError::MultipleDevicesInProgrammingMode { addresses: vec![FACTORY, sensor, FACTORY] };

    assert_eq!(
        error.to_string(),
        "only one device may be in programming mode, but answers came from 15.15.255 (2 answers), 1.1.9",
    );
}

#[test]
fn an_occupied_address_or_ambiguous_programming_mode_stops_before_writing() {
    let mut network = Network { programming: vec![FACTORY], present: vec![TARGET], ..Default::default() };
    let outcome =
        load_network(&mut network, &mut Fake::new(0x0012), DownloadOptions::individual_address(), Default::default());

    assert_eq!(outcome.result, Err(LoadError::AddressOccupied { address: TARGET }));

    assert!(!network.calls.iter().any(|call| call.starts_with("write")));

    let mut network = Network { programming: vec![FACTORY, IndividualAddress::new(1, 1, 9)], ..Default::default() };
    let outcome =
        load_network(&mut network, &mut Fake::new(0x0012), DownloadOptions::individual_address(), Default::default());

    assert_eq!(
        outcome.result,
        Err(LoadError::MultipleDevicesInProgrammingMode { addresses: vec![FACTORY, IndividualAddress::new(1, 1, 9)] })
    );

    assert!(!network.calls.iter().any(|call| call.starts_with("write")));
}

#[test]
fn a_known_serial_number_addresses_the_device_without_its_button() {
    let mut network = Network { serials: HashMap::from([(SERIAL, FACTORY)]), ..Default::default() };
    let mut target = Fake::new(0x0012);
    let state = DeviceProgrammingState { serial_number: Some(SERIAL), ..Default::default() };
    let options = DownloadOptions::individual_address() | DownloadOptions::SERIAL_NUMBER_AND_ADDRESS_VALID;
    let outcome = load_network(&mut network, &mut target, options, state);
    outcome.result.expect("the address loads");

    assert_eq!(network.calls, ["present 1.1.23", "serial?", "write 1.1.23 by serial"]);

    // An address-only download builds nothing, but the address session
    // still identifies and restarts the device; only a download that
    // follows waits for it to answer again.
    assert_eq!(target.calls, ["credential plain", "connect", "restart", "disconnect"]);
}

#[test]
fn the_default_wait_for_the_programming_button_gives_up_after_two_minutes() {
    let mut network = Network::default();
    let outcome =
        load_network(&mut network, &mut Fake::new(0x0012), DownloadOptions::individual_address(), Default::default());

    assert_eq!(outcome.result, Err(LoadError::NoDeviceInProgrammingMode));

    // The address check, then one scan a second, counted rather than timed.
    assert_eq!(network.calls.len(), 121);
}

#[test]
fn an_rf_device_is_found_by_its_serial_number_and_gets_its_domain_before_its_address() {
    let catalog = catalog("", PROGRAMMING_MODE_RESOURCE);
    let mut configured = device(&catalog);
    configured.topology.domain_address = Some(zweidraehte_project::DomainAddress::Rf([1, 2, 3, 4, 5, 6]));

    let mut network = Network { programming: vec![FACTORY], programming_serial: Some(SERIAL), ..Default::default() };
    let mut target = Fake::new(0x0012);
    target.memory.insert(0x60, 0x81);

    let request = LoadRequest {
        device: &configured,
        master_data: &catalog,
        options: DownloadOptions::individual_address(),
        access_key: None,
        local: Domain::new(Medium::Tp1, None),
        path: &DIRECT,
        ip_routing: false,
        local_address: None,
    };
    let outcome = block_on(load_device(&mut target, &mut network, request, Default::default(), &mut NoCallbacks));
    outcome.result.expect("the domain and address load");

    // The device is scanned by its serial number, as every RF device is,
    // and gets its domain whatever domain it had.
    assert_eq!(network.calls, [
        "present 1.1.23",
        "serial scan",
        "domain [01, 02, 03, 04, 05, 06] by serial",
        "write 1.1.23 by serial"
    ]);
}

#[test]
fn an_rf_device_is_sent_system_broadcasts_only_from_an_rf_interface() {
    use crate::path::BroadcastForm::{Ordinary, System};

    let catalog = catalog("", PROGRAMMING_MODE_RESOURCE);
    let mut configured = device(&catalog);
    configured.topology.domain_address = Some(zweidraehte_project::DomainAddress::Rf([1, 2, 3, 4, 5, 6]));

    for (local_medium, form) in [(Medium::Tp1, Ordinary), (Medium::Rf, System)] {
        let mut network =
            Network { programming: vec![FACTORY], programming_serial: Some(SERIAL), ..Default::default() };
        let mut target = Fake::new(0x0012);
        target.memory.insert(0x60, 0x81);

        let request = LoadRequest {
            device: &configured,
            master_data: &catalog,
            options: DownloadOptions::individual_address(),
            access_key: None,
            local: Domain::new(local_medium, None),
            path: &DIRECT,
            ip_routing: false,
            local_address: None,
        };
        let outcome = block_on(load_device(&mut target, &mut network, request, Default::default(), &mut NoCallbacks));
        outcome.result.expect("the domain and address load");

        // From TP1, a coupler would have to convert; with no coupler on the
        // way the tool's own broadcasts stay ordinary.
        assert_eq!(network.forms, [("serial scan", form, None), ("domain by serial", form, None)], "{local_medium:?}");
    }
}

#[test]
fn a_tp1_device_is_never_sent_system_broadcasts() {
    let catalog = catalog("", PROGRAMMING_MODE_RESOURCE);
    let configured = device(&catalog);

    let mut network = Network { programming: vec![FACTORY], programming_serial: Some(SERIAL), ..Default::default() };
    let request = LoadRequest {
        device: &configured,
        master_data: &catalog,
        options: DownloadOptions::individual_address(),
        access_key: None,
        local: Domain::new(Medium::Rf, None),
        path: &DIRECT,
        ip_routing: false,
        local_address: None,
    };
    let mut target = Fake::new(0x0012);
    target.memory.insert(0x60, 0x81);
    block_on(load_device(&mut target, &mut network, request, Default::default(), &mut NoCallbacks))
        .result
        .expect("the address loads");

    assert!(network.forms.iter().all(|(_, form, _)| *form == crate::path::BroadcastForm::Ordinary));
}

/// A coupler at `address` between `primary` and `secondary`, passed
/// `downwards` or not.
fn path_coupler(address: IndividualAddress, primary: Medium, secondary: Medium, downwards: bool) -> PathCoupler {
    PathCoupler {
        address,
        primary,
        secondary,
        downwards,
        features: CouplerFeatures::default(),
        segment_coupler: false,
        tool_key: None,
        access_key: None,
        routing_apdu: None,
    }
}

const RF_COUPLER: IndividualAddress = IndividualAddress::new(1, 1, 0);

#[test]
fn the_couplers_to_an_rf_device_are_opened_around_its_addressing_and_converted_for_it() {
    let catalog = catalog("", PROGRAMMING_MODE_RESOURCE);
    let mut configured = device(&catalog);
    configured.topology.domain_address = Some(zweidraehte_project::DomainAddress::Rf([1, 2, 3, 4, 5, 6]));

    let path = CommunicationPath { couplers: vec![path_coupler(RF_COUPLER, Medium::Tp1, Medium::Rf, true)] };
    let mut network = Network { programming: vec![FACTORY], programming_serial: Some(SERIAL), ..Default::default() };
    let mut target = Fake::new(0x0012);
    target.memory.insert(0x60, 0x81);

    let request = LoadRequest {
        device: &configured,
        master_data: &catalog,
        options: DownloadOptions::individual_address(),
        access_key: None,
        local: Domain::new(Medium::Tp1, None),
        path: &path,
        ip_routing: false,
        local_address: None,
    };
    block_on(load_device(&mut target, &mut network, request, Default::default(), &mut NoCallbacks))
        .result
        .expect("the domain and address load");

    // The media coupler turns the tool's ordinary broadcasts into system
    // broadcasts, so the tool sends them ordinary.
    assert_eq!(network.calls, [
        "open 1.1.0 Some(SystemBroadcast)",
        "present 1.1.23",
        "serial scan",
        "domain [01, 02, 03, 04, 05, 06] by serial",
        "write 1.1.23 by serial",
        "close"
    ]);
    assert!(network.forms.iter().all(|(_, form, _)| *form == crate::path::BroadcastForm::Ordinary));
}

#[test]
fn an_opened_path_is_closed_when_the_addressing_fails() {
    let catalog = catalog("", PROGRAMMING_MODE_RESOURCE);
    let configured = device(&catalog);

    // A TP1 device behind an RF segment: the coupler only forwards
    // broadcasts for it.
    let path = CommunicationPath { couplers: vec![path_coupler(RF_COUPLER, Medium::Tp1, Medium::Rf, false)] };
    let mut network = Network::default();
    let request = LoadRequest {
        device: &configured,
        master_data: &catalog,
        options: DownloadOptions::individual_address(),
        access_key: None,
        local: Domain::new(Medium::Tp1, None),
        path: &path,
        ip_routing: false,
        local_address: None,
    };
    let outcome =
        block_on(load_device(&mut Fake::new(0x0012), &mut network, request, Default::default(), &mut NoCallbacks));

    assert_eq!(outcome.result, Err(LoadError::NoDeviceInProgrammingMode));
    assert_eq!(network.calls.first().map(String::as_str), Some("open 1.1.0 Some(Broadcast)"));
    assert_eq!(network.calls.last().map(String::as_str), Some("close"));
}

#[test]
fn a_path_that_opens_nothing_is_neither_opened_nor_closed() {
    let catalog = catalog("", PROGRAMMING_MODE_RESOURCE);
    let configured = device(&catalog);

    let path = CommunicationPath { couplers: vec![path_coupler(RF_COUPLER, Medium::Tp1, Medium::Tp1, true)] };
    let mut network = Network { programming: vec![FACTORY], ..Default::default() };
    let mut target = Fake::new(0x0012);
    target.memory.insert(0x60, 0x81);

    let request = LoadRequest {
        device: &configured,
        master_data: &catalog,
        options: DownloadOptions::individual_address(),
        access_key: None,
        local: Domain::new(Medium::Tp1, None),
        path: &path,
        ip_routing: false,
        local_address: None,
    };
    block_on(load_device(&mut target, &mut network, request, Default::default(), &mut NoCallbacks))
        .result
        .expect("the address loads");

    assert!(!network.calls.iter().any(|call| call.starts_with("open") || call == "close"));
}

#[test]
fn the_ip_router_on_the_way_stops_converting_once_a_knx_ip_device_has_its_new_domain() {
    let mut ip_router = path_coupler(IndividualAddress::new(1, 0, 0), Medium::Ip, Medium::Tp1, false);
    ip_router.features.ip_system_broadcast = true;

    let path = CommunicationPath { couplers: vec![ip_router] };
    let mut network = Network { serials: HashMap::from([(SERIAL, FACTORY)]), ..Default::default() };
    ip_domain_load_over(&mut network, false, None, r#"<Options SupportsIpSystemBroadcast="true" />"#, &path)
        .expect("the domain and address load");

    // The load opens the path around the addressing; within it, the router
    // stops converting as soon as the device has its new domain.
    assert_eq!(network.calls, [
        "present 1.1.23",
        "serial?",
        "domain [e0, 00, 17, 0c] by serial",
        "close system broadcast 1.0.0",
        "serial?",
        "write 1.1.23 by serial"
    ]);
}

/// BCU 1 PL110's power-line configuration byte at 101h.
const PL_CONFIGURATION_RESOURCE: &str = r#"<Resource Name="ReConfig" Access="remote local1">
  <Location AddressSpace="StandardMemory" StartAddress="257"/>
  <ResourceType Length="1" Flavour="ReConfig_Bcu1PL"/><AccessRights Read="Runtime" Write="Configuration"/></Resource>"#;

/// The network load of the fixture program on a PL110 mask, found by its
/// programming button.
fn load_pl110_network(network: &mut Network, target: &mut Fake) -> LoadOutcome {
    let xml = MASTER_DATA
        .replace("{features}", "")
        .replace("{resources}", &format!("{PROGRAMMING_MODE_RESOURCE}{PL_CONFIGURATION_RESOURCE}"))
        .replace(r#"MediumTypeRefId="MT-0""#, r#"MediumTypeRefId="MT-1""#);
    let catalog: Arc<MasterData> = Arc::new(xml.parse().expect("fixture Master Data parses"));

    let configured = device(&catalog);
    let request = LoadRequest {
        device: &configured,
        master_data: &catalog,
        options: DownloadOptions::NETWORK_CONFIGURATION,
        access_key: None,
        local: Domain::new(Medium::Tp1, None),
        path: &DIRECT,
        ip_routing: false,
        local_address: None,
    };
    block_on(load_device(target, network, request, Default::default(), &mut NoCallbacks))
}

#[test]
fn a_pl110_device_reports_its_domain_in_programming_mode_and_gets_its_power_line_configuration() {
    // The first scan's domain answer is lost; the scan is repeated once.
    let pl = Some(OpenMediumDomainAddress::Pl(7));
    let mut network = Network { programming: vec![FACTORY], programming_domains: vec![None, pl], ..Default::default() };
    let mut target = Fake::new(0x0012);
    target.memory.insert(0x101, 0x40);

    let outcome = load_pl110_network(&mut network, &mut target);
    outcome.result.expect("the address loads");

    // The project describes no PL110 domain, so none is written.
    assert_eq!(network.calls, ["present 1.1.23", "domain scan", "domain scan", "write 1.1.23", "present 1.1.23"]);

    // On the address session, before the restart, the configuration byte
    // keeps its other bits and is marked as on a domain without a
    // repeater, not being one.
    assert_eq!(target.calls, [
        "credential plain",
        "connect",
        "read 0x101 1",
        "write 0x101 54",
        "restart",
        "disconnect",
        "credential plain",
        "connect",
        "disconnect"
    ]);
}

#[test]
fn a_pl110_domain_scan_is_repeated_only_while_no_device_reports_a_domain() {
    let mut network = Network {
        programming: vec![FACTORY],
        programming_domains: vec![Some(OpenMediumDomainAddress::Pl(7))],
        ..Default::default()
    };
    load_pl110_network(&mut network, &mut Fake::new(0x0012)).result.expect("the address loads");

    assert_eq!(network.calls, ["present 1.1.23", "domain scan", "write 1.1.23", "present 1.1.23"]);

    // Neither scan reported one: the first scan's answers stand.
    let mut network = Network { programming: vec![FACTORY], ..Default::default() };
    load_pl110_network(&mut network, &mut Fake::new(0x0012)).result.expect("the address loads");

    assert_eq!(network.calls, ["present 1.1.23", "domain scan", "domain scan", "write 1.1.23", "present 1.1.23"]);
}

/// A KNXnet/IP device whose IP configuration the tool manages, on routing
/// multicast address 224.0.23.12, found by its known serial number.
fn ip_domain_load(
    network: &mut Network,
    secure: bool,
    key: Option<[u8; 16]>,
) -> Result<super::network::Addressed, LoadError> {
    ip_domain_load_over(network, secure, key, "", &DIRECT)
}

/// [`ip_domain_load`] of a product with `options`, over `path`.
fn ip_domain_load_over(
    network: &mut Network,
    secure: bool,
    key: Option<[u8; 16]>,
    options: &str,
    path: &CommunicationPath,
) -> Result<super::network::Addressed, LoadError> {
    ip_domain_load_of(network, secure, key, options, path, as_ip, TARGET, None, Some(MULTICAST))
}

/// A fixture document under the mask of a KNXnet/IP router: a twisted-pair
/// mask, whose device has KNX/IP on its other side.
fn as_ip_router(xml: &str) -> String {
    xml.replace("MV-0012", "MV-091A").replace(r#"MaskVersion="18""#, r#"MaskVersion="2330""#)
}

/// The routing multicast address the fixture's IP configuration names.
const MULTICAST: [u8; 4] = [224, 0, 23, 12];

/// [`ip_domain_load_over`] of the fixture under the mask `under_mask`
/// gives it, to be addressed at `target` through an interface that sends
/// from `local_address`. The project configures its IP side for the
/// routing multicast address `multicast`, or not at all.
#[allow(clippy::too_many_arguments)]
fn ip_domain_load_of(
    network: &mut Network,
    secure: bool,
    key: Option<[u8; 16]>,
    options: &str,
    path: &CommunicationPath,
    under_mask: fn(&str) -> String,
    target: IndividualAddress,
    local_address: Option<IndividualAddress>,
    multicast: Option<[u8; 4]>,
) -> Result<super::network::Addressed, LoadError> {
    let catalog: Arc<MasterData> = Arc::new(
        under_mask(MASTER_DATA)
            .replace("{features}", "")
            .replace("{resources}", PROGRAMMING_MODE_RESOURCE)
            .parse()
            .expect("fixture Master Data parses"),
    );

    let secure_attribute = if secure { r#" IsSecureEnabled="true""# } else { "" };

    let product = ProductData::from_mtxml_str(
        &under_mask(PRODUCT)
            .replace("{options}", options)
            .replace("{secure}", &format!(r#" IPConfig="Tool"{secure_attribute}"#)),
    )
    .expect("fixture product parses")
    .bind_master_data(Arc::clone(&catalog))
    .expect("fixture document binds");

    let mut installation = InstallationConfiguration::new(target);
    let mut ip = crate::provider::ToolManagedIpConfiguration::new(
        zweidraehte_project::ProjectInstallationId::new(1, 1).expect("in range"),
        zweidraehte_project::IpAssignment::AutomaticDhcp,
        multicast.unwrap_or(MULTICAST),
        16,
    );
    let mut keys = ResolvedKeyMaterial::default();

    if secure {
        ip.security = Some(zweidraehte_project::IpSecurityIntent {
            routing: zweidraehte_project::IpServiceSecurity::Secure,
            device_management: zweidraehte_project::IpServiceSecurity::Plain,
            tunnelling: zweidraehte_project::IpServiceSecurity::Plain,
            multicast_latency_tolerance_ms: 1000,
            sync_latency_fraction: 8,
            tunnelling_users: Vec::new(),
        });
        keys = keys.with_ip_secure(crate::provider::ResolvedIpSecureConfiguration::new().with_backbone_key([0x55; 16]));
    }

    installation.topology.ip = multicast.map(|_| ip);

    let configured =
        Device::new(&product, installation, &EncodedConfiguration::default(), keys).expect("fixture device normalizes");
    let request = LoadRequest {
        device: &configured,
        master_data: &catalog,
        options: DownloadOptions::individual_address() | DownloadOptions::SERIAL_NUMBER_AND_ADDRESS_VALID,
        access_key: None,
        local: Domain::new(Medium::Tp1, None),
        path,
        ip_routing: false,
        local_address,
    };
    let mut state = DeviceProgrammingState { serial_number: Some(SERIAL), ..Default::default() };

    if let Some(key) = key {
        network.sync_keys.push(key);
        state.loaded_key = LoadedKey::Key(key.into());
    }

    // The address stage alone, on a load that has got as far as it.
    let mut device = Fake::new(0x0012);
    let mut link = DeviceLink::with_tool(&mut device, request.target(), crate::access::Tool::default());

    let mut record = Record::starting_from(state, configured.product_quirks());
    let mut loading = super::stages::Loading {
        link: &mut link,
        network,
        callbacks: &mut NoCallbacks,
        record: &mut record,
        request: request.target(),
        what: super::stages::LoadParameters { options: request.options, ip_routing: false, local_address },
    };
    let broadcasts = super::network::Broadcasts::of(&request.target(), &request.local);
    block_on(super::network::Addressing::of(&mut loading, &broadcasts, true).program())
}

#[test]
fn a_tool_managed_ip_device_gets_its_routing_multicast_address_as_its_domain_and_is_awaited() {
    let mut network = Network { serials: HashMap::from([(SERIAL, FACTORY)]), ..Default::default() };
    ip_domain_load(&mut network, false, None).expect("the domain and address load");

    // After the domain the device is asked for its address until it
    // answers, then given its new one.
    assert_eq!(network.calls, [
        "present 1.1.23",
        "serial?",
        "domain [e0, 00, 17, 0c] by serial",
        "serial?",
        "write 1.1.23 by serial"
    ]);
}

/// A KNXnet/IP router is on a twisted-pair line and still has its routing
/// multicast address as its domain. One that serves the line or the area
/// of the tool's own interface keeps the address it has: the tool's
/// telegrams travel by it.
#[test]
fn a_knxnet_ip_router_gets_its_routing_domain_unless_the_tool_talks_through_it() {
    let line_coupler = IndividualAddress::new(1, 1, 0);
    let calls = |target: IndividualAddress, local_address: Option<IndividualAddress>| {
        let mut network = Network { serials: HashMap::from([(SERIAL, FACTORY)]), ..Default::default() };
        ip_domain_load_of(&mut network, false, None, "", &DIRECT, as_ip_router, target, local_address, Some(MULTICAST))
            .expect("the address loads");
        network.calls
    };
    let has_domain = |calls: &[String]| calls.iter().any(|call| call == "domain [e0, 00, 17, 0c] by serial");

    // From another line, and from an interface whose address is not known.
    assert!(has_domain(&calls(line_coupler, Some(IndividualAddress::new(1, 2, 250)))));
    assert!(has_domain(&calls(line_coupler, None)));

    // From the router's own line.
    assert!(!has_domain(&calls(line_coupler, Some(IndividualAddress::new(1, 1, 250)))));

    // An area coupler serves every line of its area.
    let area_coupler = IndividualAddress::new(1, 0, 0);
    assert!(!has_domain(&calls(area_coupler, Some(IndividualAddress::new(1, 2, 250)))));
    assert!(has_domain(&calls(area_coupler, Some(IndividualAddress::new(2, 1, 250)))));
}

/// A product's IP side is the tool's by its mask and its `IPConfig`, with
/// or without a configuration in the project. Hardware that is not
/// IP-enabled is given none, and such a device is still put on a routing
/// domain: the system setup multicast address.
#[test]
fn an_ip_device_without_a_configuration_gets_the_system_setup_multicast_address() {
    let domain = |multicast: Option<[u8; 4]>| {
        let mut network = Network { serials: HashMap::from([(SERIAL, FACTORY)]), ..Default::default() };
        ip_domain_load_of(&mut network, false, None, "", &DIRECT, as_ip, TARGET, None, multicast)
            .expect("the domain and address load");
        network.calls.into_iter().find(|call| call.starts_with("domain")).expect("a domain is written")
    };

    assert_eq!(domain(Some([239, 1, 2, 3])), "domain [ef, 01, 02, 03] by serial");
    assert_eq!(domain(None), "domain [e0, 00, 17, 0c] by serial");
}

/// The KNXnet/IP parameter object is a matter of the mask or the hardware.
/// A device on a twisted-pair mask whose hardware does not say it is
/// IP-enabled, given an IP configuration all the same, is addressed like
/// any other.
#[test]
fn a_device_without_a_knxnet_ip_side_gets_no_routing_domain() {
    let mut network = Network { serials: HashMap::from([(SERIAL, FACTORY)]), ..Default::default() };
    let on_twisted_pair = |xml: &str| xml.to_owned();
    ip_domain_load_of(&mut network, false, None, "", &DIRECT, on_twisted_pair, TARGET, None, Some(MULTICAST))
        .expect("the address loads");

    assert_eq!(network.calls, ["present 1.1.23", "serial?", "write 1.1.23 by serial"]);
}

/// A KNXnet/IP interface on twisted pair runs a twisted-pair mask; its
/// hardware says it is IP-enabled. Its application download writes the IP
/// configuration the tool manages, which the same program on other
/// hardware does not get.
#[test]
fn ip_enabled_hardware_under_a_twisted_pair_mask_gets_its_ip_configuration() {
    let catalog: Arc<MasterData> = Arc::new(
        MASTER_DATA
            .replace("{features}", "")
            .replace("{resources}", PROGRAMMING_MODE_RESOURCE)
            .parse()
            .expect("fixture Master Data parses"),
    );
    let ip_writes = |hardware_ip_enabled: bool| {
        let product =
            ProductData::from_mtxml_str(&PRODUCT.replace("{options}", "").replace("{secure}", r#" IPConfig="Tool""#))
                .expect("fixture product parses")
                .bind_hardware_ip_enabled(hardware_ip_enabled)
                .bind_master_data(Arc::clone(&catalog))
                .expect("fixture document binds");
        let mut installation = InstallationConfiguration::new(IndividualAddress::new(1, 1, 23));
        installation.topology.ip = Some(crate::provider::ToolManagedIpConfiguration::new(
            zweidraehte_project::ProjectInstallationId::new(0, 0).expect("in range"),
            zweidraehte_project::IpAssignment::Fixed {
                address: [192, 0, 2, 5],
                subnet_mask: [255, 255, 255, 0],
                default_gateway: [192, 0, 2, 1],
            },
            [224, 0, 23, 12],
            16,
        ));
        let configured =
            Device::new(&product, installation, &EncodedConfiguration::default(), ResolvedKeyMaterial::default())
                .expect("fixture device normalizes");
        assert_eq!(configured.is_ip_enabled(), hardware_ip_enabled);

        let request = LoadRequest {
            device: &configured,
            master_data: &catalog,
            options: DownloadOptions::APPLICATION,
            access_key: None,
            local: Domain::new(Medium::Tp1, None),
            path: &DIRECT,
            ip_routing: false,
            local_address: None,
        };
        // The device object, then the KNXnet/IP parameter object, which the
        // mask does not place.
        let mut target = Fake::new(0x0012);
        target.properties.insert((0, 1), vec![0, 0]);
        target.properties.insert((1, 1), vec![0, 11]);
        target.properties.insert((1, 64), vec![0xCC, 0x1B, 0xE0, 0x80, 0x90, 0x6C]);
        // Its mask gives the object's properties no types: the device
        // describes each by the length of its element.
        for (pid, length) in [(51, 2), (55, 1), (60, 4), (61, 4), (62, 4), (66, 4), (67, 1), (76, 1)] {
            target.properties.insert((1, pid), vec![0; length]);
        }
        let outcome = block_on(load_device(
            &mut target,
            &mut NoNetwork,
            request,
            DeviceProgrammingState::default(),
            &mut NoCallbacks,
        ));

        // The rest of the fixture download may fail; the IP writes are what
        // is checked.
        let _ = outcome.result;
        target
            .calls
            .into_iter()
            .filter(|call| call.starts_with("ip pid") || call.starts_with("write Index(1)"))
            .collect::<Vec<_>>()
    };

    // PIDs 51, 66, 67, 76, 55 and the fixed address 60 to 62.
    assert_eq!(ip_writes(true), [
        "write Index(1) pid 51[1] 0000",
        "ip pid 66[1] e0",
        "ip pid 67[1] 10",
        "ip pid 76[1] 00",
        "ip pid 55[1] 01",
        "ip pid 60[1] c0",
        "ip pid 61[1] ff",
        "ip pid 62[1] c0",
    ]);
    assert!(ip_writes(false).is_empty());
}

#[test]
fn the_backbone_key_travels_in_the_domain_only_under_a_proven_key() {
    // Without a key the secure product is not even synchronised; the
    // domain guard behind that check never sees a plain secret.
    let mut network = Network { serials: HashMap::from([(SERIAL, FACTORY)]), ..Default::default() };

    assert_eq!(ip_domain_load(&mut network, true, None), Err(LoadError::KeyDidNotWork));
    assert!(!network.calls.iter().any(|call| call.starts_with("domain")));

    let mut network = Network { serials: HashMap::from([(SERIAL, FACTORY)]), ..Default::default() };
    ip_domain_load(&mut network, true, Some(FDSK)).expect("the secured domain loads");

    let mut secure = vec![0xE0, 0x00, 0x17, 0x0C, 0x01];
    secure.extend([0x55; 16]);

    assert!(network.calls.contains(&format!("domain {secure:02x?} by serial key {:02x}", FDSK[0])));
}

#[test]
fn an_ip_secure_product_is_synchronised_for_system_broadcasts_without_declaring_them() {
    use crate::path::BroadcastForm::Ordinary;

    // The product does not claim KNX/IP system broadcasts, but an IP
    // Secure product whose IP configuration the tool manages counts as
    // handling them. From TP1 the frame stays an ordinary broadcast.
    let mut network = Network { serials: HashMap::from([(SERIAL, FACTORY)]), ..Default::default() };
    ip_domain_load(&mut network, true, Some(FDSK)).expect("the secured domain loads");

    assert!(network.forms.contains(&("sync", Ordinary, Some(true))), "{:?}", network.forms);
}

/// Waits for the button for `scans` scans, then answers `then`.
struct SwitchToSerial {
    scans: u32,
    asked: Vec<Duration>,
    then: ProgrammingModeWait,
}

impl LoadCallbacks for SwitchToSerial {
    async fn access_key(&mut self, _level: u8) -> Option<u32> {
        None
    }

    async fn confirm_full_download(&mut self) -> bool {
        false
    }

    async fn confirm_replacement(&mut self, _previous: [u8; 6], _current: [u8; 6]) -> Replacement {
        Replacement::Declined
    }

    async fn confirm_unexpected_key(&mut self) -> bool {
        false
    }

    async fn awaiting_programming_mode(
        &mut self,
        _address: IndividualAddress,
        waited: Duration,
    ) -> ProgrammingModeWait {
        self.asked.push(waited);

        if self.asked.len() > self.scans as usize { self.then } else { ProgrammingModeWait::Continue }
    }

    async fn unload_conflicting_device(&mut self, _address: IndividualAddress) -> bool {
        false
    }
}

#[test]
fn the_caller_switches_from_the_button_to_the_serial_number_while_waiting() {
    // The request does not say the serial number is valid, so the load
    // waits for the button until the caller switches.
    let mut network = Network { serials: HashMap::from([(SERIAL, FACTORY)]), ..Default::default() };
    let state = DeviceProgrammingState { serial_number: Some(SERIAL), ..Default::default() };
    let mut callbacks = SwitchToSerial { scans: 2, asked: Vec::new(), then: ProgrammingModeWait::UseSerialNumber };
    let outcome = load_network_with(
        &mut network,
        &mut Fake::new(0x0012),
        DownloadOptions::individual_address(),
        state,
        &mut callbacks,
    );
    outcome.result.expect("the address loads by serial number");

    assert_eq!(callbacks.asked, [Duration::ZERO, Duration::from_secs(1), Duration::from_secs(2)]);

    // A product without Data Secure is awaited by its address until the
    // caller switches to the serial number.
    assert_eq!(network.calls, ["present 1.1.23", "scan", "scan", "serial?", "write 1.1.23 by serial"]);

    // Without a known serial number there is nothing to switch to.
    let mut network = Network::default();
    let outcome = load_network_with(
        &mut network,
        &mut Fake::new(0x0012),
        DownloadOptions::individual_address(),
        Default::default(),
        &mut SwitchToSerial { scans: 0, asked: Vec::new(), then: ProgrammingModeWait::UseSerialNumber },
    );

    assert!(matches!(outcome.result, Err(LoadError::Unsupported(_))));

    // A cancelled wait says so, rather than that no device was found.
    let outcome = load_network_with(
        &mut Network::default(),
        &mut Fake::new(0x0012),
        DownloadOptions::individual_address(),
        Default::default(),
        &mut SwitchToSerial { scans: 1, asked: Vec::new(), then: ProgrammingModeWait::Cancel },
    );

    assert_eq!(outcome.result, Err(LoadError::ProgrammingModeWaitCancelled));
}

/// The procedure built for the fixture program on a coupler whose
/// secondary medium is RF, in RF domain 010203040506.
fn rf_coupler_procedure(local_medium: Option<Medium>) -> Vec<String> {
    let xml = MASTER_DATA
        .replace("{features}", "")
        .replace("{resources}", "")
        .replace(r#"MediumTypeRefId="MT-0""#, r#"MediumTypeRefId="MT-0" OtherMediumTypeRefId="MT-2""#);
    let rf_catalog: Arc<MasterData> = Arc::new(xml.parse().expect("fixture Master Data parses"));
    let product = ProductData::from_mtxml_str(&PRODUCT.replace("{options}", "").replace("{secure}", ""))
        .expect("fixture product parses")
        .bind_master_data(Arc::clone(&rf_catalog))
        .expect("fixture document binds");

    let mut installation = InstallationConfiguration::new(IndividualAddress::new(1, 1, 23));
    installation.topology.domain_address = Some(zweidraehte_project::DomainAddress::Rf([1, 2, 3, 4, 5, 6]));

    let device = Device::new(&product, installation, &EncodedConfiguration::default(), ResolvedKeyMaterial::default())
        .expect("fixture device normalizes");
    let profile = crate::build::device_profile(&rf_catalog, "MV-0012", &device).expect("the fixture mask resolves");
    let built = crate::build(&BuildInput {
        device: &device,
        profile: &profile,
        options: DownloadOptions::APPLICATION | DownloadOptions::MEDIUM_CONFIGURATION,
        access: DeviceAccess::Remote,
        online: &OnlineFacts { local_medium, ..Default::default() },
    })
    .expect("the fixture builds");
    let procedure = built.procedure.expect("the fixture mask has a load procedure");
    procedure.controls().iter().map(|control| format!("{:?}", control.as_record())).collect()
}

#[test]
fn an_rf_coupler_configured_online_from_another_medium_gets_its_domain_before_disconnecting() {
    let controls = rf_coupler_procedure(Some(Medium::Tp1));
    let domain = controls
        .iter()
        .position(|control| control.contains("prop_id: 56") && control.contains("010203040506"))
        .expect("the procedure writes the domain address");

    assert!(controls[domain].contains("obj_type: Some(19)") && controls[domain].contains("verify: true"));
    assert!(controls[domain + 1].contains("LdCtrlDisconnect"));

    // Offline, or from an RF interface, the domain is not the procedure's.
    for local_medium in [None, Some(Medium::Rf)] {
        let controls = rf_coupler_procedure(local_medium);
        assert!(!controls.iter().any(|control| control.contains("prop_id: 56")));
    }
}

/// A plain, secure-capable coupler whose router object (index 1) reports
/// coupler type `running`, loaded as the line coupler it is configured as.
fn load_coupler(running: u8) -> Fake {
    load_coupler_of_mask(COUPLER_MASK, running)
}

/// The same under `mask` in place of the fixture's coupler mask.
fn load_coupler_of_mask(mask: u16, running: u8) -> Fake {
    let (target, outcome) = load_coupler_with(mask, running, "", DownloadOptions::APPLICATION, Fake::new(mask));
    outcome.result.expect("the coupler downloads");

    target
}

/// Load the secure-capable coupler of `mask`, whose router object reports
/// coupler type `running`, into `target` with `options`. `resources` adds
/// resources to the mask.
fn load_coupler_with(
    mask: u16,
    running: u8,
    resources: &str,
    options: DownloadOptions,
    mut target: Fake,
) -> (Fake, LoadOutcome) {
    let of_mask = |xml: &str| {
        as_coupler(xml)
            .replace("MV-0920", &format!("MV-{mask:04X}"))
            .replace(r#"MaskVersion="2336""#, &format!(r#"MaskVersion="{mask}""#))
    };
    let catalog: Arc<MasterData> = Arc::new(
        of_mask(MASTER_DATA)
            .replace("{features}", "")
            .replace("{resources}", resources)
            .parse()
            .expect("fixture Master Data parses"),
    );
    let product = ProductData::from_mtxml_str(
        &of_mask(PRODUCT).replace("{options}", "").replace("{secure}", r#" IsSecureEnabled="true""#),
    )
    .expect("fixture product parses")
    .bind_master_data(Arc::clone(&catalog))
    .expect("fixture document binds");
    let configured = Device::new(
        &product,
        InstallationConfiguration::new(IndividualAddress::new(1, 1, 23)),
        &EncodedConfiguration::default(),
        ResolvedKeyMaterial::default(),
    )
    .expect("fixture device normalizes");
    target.properties.insert((0, 1), vec![0, 0]);
    target.properties.insert((1, 1), vec![0, 6]);
    target.properties.insert((1, 59), vec![running]);

    let request = LoadRequest {
        device: &configured,
        master_data: &catalog,
        options,
        access_key: None,
        local: Domain::new(Medium::Tp1, None),
        path: &DIRECT,
        ip_routing: false,
        local_address: None,
    };
    let outcome = block_on(load_device(
        &mut target,
        &mut NoNetwork,
        request,
        DeviceProgrammingState::default(),
        &mut NoCallbacks,
    ));

    (target, outcome)
}

#[test]
fn a_coupler_running_as_another_coupler_type_is_reset_before_the_download() {
    let check =
        ["connect", "read Index(0) pid 71", "read Index(0) pid 1", "read Index(1) pid 1", "read Index(1) pid 59"];

    let target = load_coupler(0);
    let calls = reconciliation(&target);
    let start = calls.len() - check.len() - 2;
    assert_eq!(calls[start..], [&check[..], &["master reset 7", "disconnect"]].concat());

    let target = load_coupler(1);
    let calls = reconciliation(&target);
    assert_eq!(calls[calls.len() - check.len() - 1..], [&check[..], &["disconnect"]].concat());
}

/// A partial download of a coupler that runs as another coupler type
/// becomes a full one only where the reset happened. A device that refuses
/// the reset still holds its program, so the partial download goes on.
#[test]
fn a_coupler_that_refuses_the_reset_is_loaded_as_asked() {
    for refuses in [false, true] {
        let mut target = holding(1, PROGRAM);
        target.descriptor = 0x0920;
        target.refuses_master_reset = refuses;

        let (target, outcome) = load_coupler_with(0x0920, 0, PARTIAL_RESOURCES, DownloadOptions::parameters(), target);
        outcome.result.expect("the coupler downloads");

        assert!(target.calls.iter().any(|call| call == "master reset 7"));
        assert_eq!(outcome.state.communication_part_loaded, !refuses, "refuses={refuses}");
    }
}

/// A KNXnet/IP router has KNX/IP on its other side, so at a device
/// address it is no line coupler of two twisted-pair lines: whatever
/// coupler type it reports, it is not asked and not reset.
#[test]
fn a_coupler_with_another_medium_on_its_other_side_keeps_its_coupler_type() {
    let target = load_coupler_of_mask(0x091A, 0);

    assert!(!target.calls.iter().any(|call| call.contains("pid 59") || call.starts_with("master reset")));
}

/// Only peers the SIAT records as 0 are asked; the number a peer answers
/// goes into its row as it is, and one that does not answer, or answers 0,
/// keeps the row.
#[test]
fn secure_peers_that_answer_update_their_siat_entries_and_absent_ones_keep_theirs() {
    let catalog = catalog("", "");
    let answering = IndividualAddress::new(1, 1, 30);
    let absent = IndividualAddress::new(1, 1, 31);
    let known = IndividualAddress::new(1, 1, 32);
    let zero = IndividualAddress::new(1, 1, 33);
    let mut configured = secure_device(&catalog, true);
    configured.keys = configured
        .keys
        .clone()
        .with_application_security(SecurityConfig::new(
            Vec::new(),
            vec![(answering, 0), (absent, 0), (known, 7), (zero, 0)],
            Vec::new(),
        ))
        .with_secure_peers(
            [answering, absent, known, zero]
                .into_iter()
                .map(|address| crate::provider::SecurePeer {
                    address,
                    tool_key: [0x77; 16].into(),
                    serial_number: None,
                })
                .collect(),
        );

    let mut network =
        Network { sequences: HashMap::from([(answering, 0x100), (known, 0x200), (zero, 0)]), ..Default::default() };
    let peered =
        block_on(super::stages::read_peer_sequences(&mut network, &configured)).expect("the device has secure peers");

    assert_eq!(network.calls, ["sequence 1.1.30 key 77", "sequence 1.1.31 key 77", "sequence 1.1.33 key 77"]);

    let siat = peered.keys.application_security().expect("security stays configured").siat();
    assert_eq!(siat, [(answering, 0x100), (absent, 0), (known, 7), (zero, 0)]);
}

#[test]
fn a_failed_load_records_no_serial_number_for_a_device_that_had_none_on_record() {
    // The device reports its serial number as it is identified, and then
    // answers no memory service.
    let failing = |state: DeviceProgrammingState| {
        let mut target = secure_target(false, None);
        target.passes = Some(0);

        let outcome = load_secure(false, &mut target, state, &mut NoCallbacks);

        assert!(target.calls.iter().any(|call| call == "read Index(0) pid 11"));

        outcome.result.expect_err("the load fails");
        outcome.state.serial_number
    };

    assert_eq!(failing(DeviceProgrammingState::default()), None);

    // A number already on record stays there.
    let recorded = DeviceProgrammingState { serial_number: Some(SERIAL), ..Default::default() };
    assert_eq!(failing(recorded), Some(SERIAL));

    // A load that completes records what it read.
    let mut target = secure_target(false, None);
    let outcome = load_secure(false, &mut target, DeviceProgrammingState::default(), &mut NoCallbacks);
    outcome.result.expect("the load completes");

    assert_eq!(outcome.state.serial_number, Some(SERIAL));
}

/// Verify that each connection to a slow RF Multi receiver requests fast reception
/// using the connection credential and refreshes the receiver's timer on disconnect.
#[test]
fn a_slow_receiver_is_asked_to_receive_fast_around_every_connection() {
    let catalog = catalog("", "");
    let mut slow = device(&catalog);
    slow.rf.receives = Some(zweidraehte_ets_files::schema::RfReception::Slow);

    let secured = Credential::secure([0x5a; 16], None);

    let mut target = Fake::new(0x0012);
    let mut bounded = link_past(&mut target, &DIRECT, &catalog, &slow, crate::access::Tool::default());
    block_on(bounded.connect(false, &Credential::Plain)).expect("the device connects");
    block_on(bounded.disconnect()).expect("the connection closes");

    // A closing that closes nothing lets no device go.
    block_on(bounded.disconnect()).expect("nothing is open");
    block_on(bounded.connect(false, &secured)).expect("the device connects");
    block_on(bounded.disconnect()).expect("the connection closes");

    assert_eq!(target.calls, [
        "fast reception 30 plain",
        "credential plain",
        "connect",
        "disconnect",
        "fast reception 5 plain",
        "disconnect",
        "fast reception 30 key 5a",
        "credential key 5a",
        "connect",
        "disconnect",
        "fast reception 5 key 5a",
    ]);

    // A command nothing answered is sent once more, and the connection is
    // tried whatever came of it.
    let mut target = Fake::new(0x0012);
    target.asleep = 3;

    let mut bounded = link_past(&mut target, &DIRECT, &catalog, &slow, crate::access::Tool::default());
    block_on(bounded.connect(false, &Credential::Plain)).expect("the device connects");

    assert_eq!(target.calls[..2], ["fast reception 30 plain", "fast reception 30 plain"]);
    assert_eq!(target.calls[2..], ["credential plain", "connect"]);

    // A task that failed with its connection open closes it the same way.
    let mut target = Fake::new(0x0012);
    let mut bounded = link_past(&mut target, &DIRECT, &catalog, &slow, crate::access::Tool::default());
    block_on(bounded.connect(false, &Credential::Plain)).expect("the device connects");
    block_on(bounded.close_after(false));
    block_on(bounded.close_after(true));
    block_on(bounded.close_after(true));

    assert_eq!(target.calls[3..], ["disconnect", "fast reception 5 plain"]);

    // A connection that did not open leaves nothing to let go.
    let mut target = Fake::new(0x0012);
    target.absent = true;

    let mut bounded = link_past(&mut target, &DIRECT, &catalog, &slow, crate::access::Tool::default());
    block_on(bounded.connect(false, &Credential::Plain)).expect_err("nothing answers");
    block_on(bounded.disconnect()).expect("nothing is open");

    assert_eq!(target.calls, ["fast reception 30 plain", "credential plain", "connect", "disconnect"]);

    // Any other device is asked nothing.
    let mut target = Fake::new(0x0012);
    let configured = device(&catalog);
    let mut bounded = link_past(&mut target, &DIRECT, &catalog, &configured, crate::access::Tool::default());
    block_on(bounded.connect(false, &Credential::Plain)).expect("the device connects");
    block_on(bounded.disconnect()).expect("the connection closes");

    assert_eq!(target.calls, ["credential plain", "connect", "disconnect"]);
}

#[test]
fn an_extended_service_that_fails_on_long_frames_is_repeated_once_on_shorter_ones() {
    use crate::access::MemorySpace;

    let catalog = catalog("", "");
    let read = |passes: u16, extended: bool| {
        let mut target = Fake::new(0x0012);
        target.max_apdu = 55;
        target.passes = Some(passes);

        let configured = device(&catalog);
        let mut bounded = link_past(&mut target, &DIRECT, &catalog, &configured, crate::access::Tool::default());
        block_on(bounded.connect(false, &Credential::Plain)).expect("the device connects");

        let answer = block_on(bounded.read_memory(MemorySpace::Standard, 0x4000, 1, extended));
        (answer.is_ok(), bounded.carried_apdu(), target.calls.split_off(2))
    };

    // The connection falls back to shorter frames and keeps them.
    let (answered, carried, calls) = read(40, true);

    assert!(answered);
    assert_eq!(carried, Some(40));
    assert_eq!(calls, ["read 0x4000 1", "limit 40", "read 0x4000 1"]);

    // It does so once: what fails on the shorter frames too has failed.
    let (answered, carried, calls) = read(15, true);

    assert!(!answered);
    assert_eq!(carried, Some(40));
    assert_eq!(calls, ["read 0x4000 1", "limit 40", "read 0x4000 1"]);

    // A standard service is not repeated.
    let (answered, carried, calls) = read(40, false);

    assert!(!answered);
    assert_eq!(carried, None);
    assert_eq!(calls, ["read 0x4000 1"]);
}

#[test]
fn a_mask_that_leaves_its_management_style_to_the_device_has_it_read() {
    use crate::profile::{DeviceAccess, ManagementStyle, ResourceName};

    // The style is one byte of memory, and the application's load status
    // exists for load state machines only.
    let resources = r#"<Resource Name="ManagementStyle" Access="remote">
  <Location AddressSpace="StandardMemory" StartAddress="277"/>
  <ResourceType Length="1"/><AccessRights Read="Runtime" Write="None"/></Resource>
<Resource Name="ApplicationLoadStatus" Access="remote" MgmtStyle="lsm">
  <Location AddressSpace="SystemProperty" InterfaceObjectRef="3" PropertyID="5" StartAddress="0"/>
  <ResourceType Length="1"/><AccessRights Read="Runtime" Write="None"/></Resource>"#;
    let catalog = catalog("", resources);
    let configured = device(&catalog);
    let profile = crate::build::device_profile(&catalog, "MV-0012", &configured).expect("the fixture mask resolves");
    let style = |byte: Option<u8>| {
        let mut target = Fake::new(0x0012);

        if let Some(byte) = byte {
            target.memory.insert(277, byte);
        }

        let style = block_on(crate::interp::management_style(&mut target, &profile, 15));

        assert_eq!(target.calls, ["read 0x115 1"]);

        style.expect("the mask leaves the style to the device")
    };

    assert_eq!(style(None), ManagementStyle::LoadStateMachine);
    assert_eq!(style(Some(0)), ManagementStyle::LoadStateMachine);
    assert_eq!(style(Some(0xFB)), ManagementStyle::Simple);

    // A connection that is to be secured asks first, in plain, and
    // synchronises after.
    let mut target = Fake::new(0x0012);
    target.device_key = Some(TOOL_KEY);

    let mut link = link_past(&mut target, &DIRECT, &catalog, &configured, crate::access::Tool::default());
    block_on(link.reach(false, &Credential::secure(TOOL_KEY, None))).expect("the device holds the key");

    assert_eq!(target.calls, ["credential key 70", "connect", "read 0x115 1", "synchronize"]);

    // The style decides whether the device has the load status at all.
    let status = |style| profile.resource(ResourceName::ApplicationLoadStatus, DeviceAccess::Remote, Some(style));
    assert!(status(ManagementStyle::LoadStateMachine).is_some());
    assert!(status(ManagementStyle::Simple).is_none());

    // A mask that names no style has none read.
    let plain = self::catalog("", "");
    let profile = crate::build::device_profile(&plain, "MV-0012", &configured).expect("the fixture mask resolves");

    let mut target = Fake::new(0x0012);
    assert_eq!(block_on(crate::interp::management_style(&mut target, &profile, 15)), None);
    assert!(target.calls.is_empty());
}

#[test]
fn memory_is_read_by_the_extended_service_beyond_a_standard_frame_or_64_kib() {
    use crate::access::MemorySpace;

    let catalog = catalog("", "");
    let read = |options: &str, max_apdu: u16, space: MemorySpace, address: u32, count: u32| {
        let configured = device_with(&catalog, options);
        let profile =
            crate::build::device_profile(&catalog, "MV-0012", &configured).expect("the fixture mask resolves");

        let mut target = Fake::new(0x0012);
        block_on(crate::interp::read_device_memory(&mut target, &profile, max_apdu, space, address, count))
            .expect("the fake answers every read");
        target.extended[0]
    };
    let with = r#"<Options SupportsExtendedMemoryServices="true" />"#;

    // A device without the extended services is never read by them.
    assert!(!read("", 55, MemorySpace::Standard, 0x0104, 1));
    assert!(!read("", 15, MemorySpace::User, 0x1_0000, 4));

    // One with them: not in a standard frame, unless the range leaves
    // what the standard service addresses.
    assert!(!read(with, 15, MemorySpace::Standard, 0x0104, 1));
    assert!(!read(with, 15, MemorySpace::Standard, 0xFFFC, 4));
    assert!(read(with, 15, MemorySpace::Standard, 0xFFFC, 5));
    assert!(read(with, 16, MemorySpace::Standard, 0x0104, 1));
    assert!(read(with, 55, MemorySpace::User, 0x1_0000, 4));
}

// ================================================================================
// Quirks
// ================================================================================

/// A table that gives the fixture program's manufacturer (00FA) the
/// quirks of the tests below.
const FIXTURE_QUIRKS: &str = r#"
[[rule]]
id = "fixture-memory"
reason = "The fixture's devices do not answer the extended memory services."
match = { manufacturer = 0x00FA }
quirks = [{ kind = "standard_memory_after_failed_extended" }]

[[rule]]
id = "fixture-alias"
reason = "A fixture device may report manufacturer 1234h."
match = { reported_manufacturer = 0x1234 }
quirks = [{ kind = "manufacturer_stands_for", manufacturer = 0x00FA }]
"#;

/// Load the fixture device, with `quirks` added to the shipped catalog.
fn load_with_quirks(catalog: &Arc<MasterData>, options: &str, quirks: &str, target: &mut Fake) -> LoadOutcome {
    let mut configured = device_with(catalog, options);
    configured.quirks.extend_from_toml(quirks).expect("the fixture table parses");

    let request = LoadRequest {
        device: &configured,
        master_data: catalog,
        options: DownloadOptions::APPLICATION,
        access_key: None,
        local: Domain::new(Medium::Tp1, None),
        path: &DIRECT,
        ip_routing: false,
        local_address: None,
    };
    block_on(load_device(target, &mut NoNetwork, request, DeviceProgrammingState::default(), &mut NoCallbacks))
}

#[test]
fn a_device_with_the_quirk_is_written_by_the_standard_service_after_the_extended_one_failed() {
    let catalog = catalog("", "");
    let extended = r#"<Options SupportsExtendedMemoryServices="true" />"#;
    let quirk = crate::Quirk::StandardMemoryAfterFailedExtended;

    // Without the quirk the failed service ends the load, and nothing is
    // reported: the device has no quirk to act on.
    let mut target = Fake::new(0x0012);
    target.no_extended_memory = true;

    let outcome = load_with_quirks(&catalog, extended, "", &mut target);

    assert!(outcome.result.is_err());
    assert_eq!(target.extended, [true]);
    assert_eq!(outcome.warnings, []);

    // With it the write is repeated by the standard service, and the load
    // says that it acted on the quirk.
    let mut target = Fake::new(0x0012);
    target.no_extended_memory = true;

    let outcome = load_with_quirks(&catalog, extended, FIXTURE_QUIRKS, &mut target);
    outcome.result.expect("the standard service answers");

    assert_eq!(target.extended, [true, false]);
    assert_eq!(target.memory.get(&0x100), Some(&1));
    assert_eq!(outcome.warnings, [LoadWarning::QuirkApplied(quirk)]);

    // A device with the quirk whose extended services work is loaded by
    // them, and the quirk never comes into play.
    let mut target = Fake::new(0x0012);
    let outcome = load_with_quirks(&catalog, extended, FIXTURE_QUIRKS, &mut target);
    outcome.result.expect("the extended service answers");

    assert_eq!(target.extended, [true]);
    assert_eq!(outcome.warnings, []);
}

#[test]
fn a_reported_manufacturer_that_stands_for_the_programs_is_accepted() {
    let catalog = catalog("", MANUFACTURER_RESOURCE);
    let mut target = Fake::new(0x0012);
    target.properties.insert((0, 12), vec![0x12, 0x34]);

    let refused = load_with_quirks(&catalog, "", "", &mut target);
    assert_eq!(refused.result, Err(LoadError::IncompatibleManufacturer { device: 0x1234, program: 0x00FA }));

    let mut target = Fake::new(0x0012);
    target.properties.insert((0, 12), vec![0x12, 0x34]);

    let outcome = load_with_quirks(&catalog, "", FIXTURE_QUIRKS, &mut target);
    outcome.result.expect("1234h stands for the program's manufacturer");

    assert_eq!(outcome.warnings, [LoadWarning::QuirkApplied(crate::Quirk::ManufacturerStandsFor {
        manufacturer: 0x00FA
    })]);

    // The shipped rules: ABB2h is manufacturer 0002h, which is not this
    // program's, so the device is refused as one of 0002h.
    let mut target = Fake::new(0x0012);
    target.properties.insert((0, 12), vec![0xAB, 0xB2]);

    let outcome = load_with_quirks(&catalog, "", "", &mut target);
    assert_eq!(outcome.result, Err(LoadError::IncompatibleManufacturer { device: 0x0002, program: 0x00FA }));
}

#[test]
fn a_device_that_may_hold_its_access_key_reversed_is_asked_so_last() {
    const REVERSED: &str = "[[rule]]\nid = \"t\"\nreason = \"\"\nmatch = { manufacturer = 0x00FA }\nquirks = [{ kind = \"access_key_octets_reversed\" }]";

    let catalog = catalog(r#"<Feature Name="AuthorizeLevels" Value="3" />"#, "");
    let attempt = |quirks: &str| {
        let mut configured = device(&catalog);
        configured.quirks.extend_from_toml(quirks).expect("the fixture table parses");

        let mut target = Fake::new(0x0012);
        target.keys.insert(0x4433_2211, 1);

        let request = LoadRequest {
            device: &configured,
            master_data: &catalog,
            options: DownloadOptions::APPLICATION,
            access_key: Some(0x1122_3344),
            local: Domain::new(Medium::Tp1, None),
            path: &DIRECT,
            ip_routing: false,
            local_address: None,
        };
        let outcome = block_on(load_device(
            &mut target,
            &mut NoNetwork,
            request,
            DeviceProgrammingState::default(),
            &mut NoCallbacks,
        ));
        let asked: Vec<String> = target.calls.iter().filter(|call| call.starts_with("authorize")).cloned().collect();
        (outcome, asked)
    };

    // Where no key grants the download level, the connection is left
    // under the best of them: the first asked of several equally bad.
    let (refused, asked) = attempt("");

    assert!(matches!(refused.result, Err(LoadError::AccessDenied { .. })));
    assert_eq!(asked, ["authorize 11223344", "authorize ffffffff", "authorize 11223344"]);

    let (outcome, asked) = attempt(REVERSED);
    outcome.result.expect("the reversed key grants access");

    assert_eq!(asked, ["authorize 11223344", "authorize ffffffff", "authorize 44332211"]);
    assert_eq!(outcome.warnings, [LoadWarning::QuirkApplied(crate::Quirk::AccessKeyOctetsReversed)]);
}

#[test]
fn a_device_that_is_slow_after_its_restart_is_left_alone_for_longer() {
    const QUIET: &str = "[[rule]]\nid = \"t\"\nreason = \"\"\nmatch = { manufacturer = 0x00FA }\nquirks = [{ kind = \"quiet_after_restart\", milliseconds = 10000 }]";

    let catalog = catalog("", PROGRAMMING_MODE_RESOURCE);
    let first_wait_after_restart = |quirks: &str| {
        let mut configured = device(&catalog);
        configured.quirks.extend_from_toml(quirks).expect("the fixture table parses");

        let mut network = Network { programming: vec![FACTORY], ..Default::default() };
        let mut target = Fake::new(0x0012);
        target.memory.insert(0x60, 0x81);

        let request = LoadRequest {
            device: &configured,
            master_data: &catalog,
            options: DownloadOptions::APPLICATION | DownloadOptions::INDIVIDUAL_ADDRESS,
            access_key: None,
            local: Domain::new(Medium::Tp1, None),
            path: &DIRECT,
            ip_routing: false,
            local_address: None,
        };
        let outcome = block_on(load_device(
            &mut target,
            &mut network,
            request,
            DeviceProgrammingState::default(),
            &mut NoCallbacks,
        ));
        outcome.result.expect("the address and application load");
        target.delays.iter().copied().max()
    };

    assert_eq!(first_wait_after_restart(""), Some(1200));
    assert_eq!(first_wait_after_restart(QUIET), Some(10_000));
}

// ================================================================================
// Unload
// ================================================================================

/// The fixture mask with an Unload procedure that ends its connection.
fn unload_catalog(resources: &str) -> Arc<MasterData> {
    Arc::new(unload_master_data(resources).parse().expect("fixture Master Data parses"))
}

/// The fixture Master Data with an unload procedure for its mask.
fn unload_master_data(resources: &str) -> String {
    MASTER_DATA.replace("{features}", "").replace("{resources}", resources).replace(
        "</Procedures>",
        r#"<Procedure ProcedureType="Unload" ProcedureSubType="all" Access="remote">
            <LdCtrlConnect />
            <LdCtrlDisconnect />
          </Procedure>
        </Procedures>"#,
    )
}

/// A device holding everything a full download loads.
fn loaded() -> DeviceProgrammingState {
    DeviceProgrammingState {
        individual_address_loaded: true,
        medium_config_loaded: true,
        application_program_loaded: true,
        parameters_loaded: true,
        communication_part_loaded: true,
        ..Default::default()
    }
}

fn unload(
    catalog: &Arc<MasterData>,
    target: &mut Fake,
    network: &mut Network,
    options: DownloadOptions,
) -> LoadOutcome {
    unload_over(catalog, target, network, options, &DIRECT)
}

fn unload_over(
    catalog: &Arc<MasterData>,
    target: &mut Fake,
    network: &mut Network,
    options: DownloadOptions,
    path: &CommunicationPath,
) -> LoadOutcome {
    let configured = device(catalog);
    let request =
        UnloadRequest { device: &configured, master_data: catalog, options, access_key: None, path, local: None };
    block_on(unload_device(target, network, request, loaded(), &mut Key(None)))
}

#[test]
fn an_unload_takes_a_devices_access_keys_away_when_told_to_or_when_the_key_had_to_be_supplied() {
    const KEY: u32 = 0x1234_5678;

    // A mask of three access levels, and a device that lets its key in at
    // the second of them.
    let xml = MASTER_DATA
        .replace("{features}", r#"<Feature Name="AuthorizeLevels" Value="3" />"#)
        .replace("{resources}", "")
        .replace(
            "</Procedures>",
            r#"<Procedure ProcedureType="Unload" ProcedureSubType="all" Access="remote">
                <LdCtrlConnect />
                <LdCtrlDisconnect />
              </Procedure>
            </Procedures>"#,
        );
    let catalog: Arc<MasterData> = Arc::new(xml.parse().expect("fixture Master Data parses"));

    let configured = device(&catalog);
    let key_writes = |options: DownloadOptions, project_key: Option<u32>, supplied: Option<u32>| {
        let mut target = Fake::new(0x0012);
        target.keys.insert(KEY, 1);

        let request = UnloadRequest {
            device: &configured,
            master_data: &catalog,
            options,
            access_key: project_key,
            path: &DIRECT,
            local: None,
        };
        let outcome =
            block_on(unload_device(&mut target, &mut Network::default(), request, loaded(), &mut Key(supplied)));
        outcome.result.expect("the unload succeeds");

        let writes: Vec<String> = target.calls.into_iter().filter(|call| call.starts_with("key ")).collect();
        writes
    };
    let application = DownloadOptions::APPLICATION;

    // The project's key lets the tool in, and the device keeps it.
    assert!(key_writes(application, Some(KEY), None).is_empty());

    // Told to, the task gives every level from the granted one down the
    // unset key. The level above the granted one is not its to change.
    let freed = ["key 1 ffffffff", "key 2 ffffffff"];
    assert_eq!(key_writes(application | DownloadOptions::LOCK_DEVICE, Some(KEY), None), freed);

    // A key the caller had to supply is not on record anywhere: it goes
    // too, asked or not.
    assert_eq!(key_writes(application, None, Some(KEY)), freed);

    // A device that needs no key has none to lose.
    let mut open = Fake::new(0x0012);
    open.keys.insert(NO_KEY, 0);

    let request = UnloadRequest {
        device: &configured,
        master_data: &catalog,
        options: application | DownloadOptions::LOCK_DEVICE,
        access_key: None,
        path: &DIRECT,
        local: None,
    };
    block_on(unload_device(&mut open, &mut Network::default(), request, loaded(), &mut Key(None)))
        .result
        .expect("the unload succeeds");

    assert!(!open.calls.iter().any(|call| call.starts_with("key ")), "{:?}", open.calls);
}

#[test]
fn a_secured_unload_needs_a_way_that_carries_its_frames() {
    let catalog = unload_catalog("");
    let configured = device(&catalog);
    let unload_secured = |target: &mut Fake| {
        let request = UnloadRequest {
            device: &configured,
            master_data: &catalog,
            options: DownloadOptions::APPLICATION,
            access_key: None,
            path: &DIRECT,
            local: None,
        };
        let state = DeviceProgrammingState { loaded_key: LoadedKey::Key(TOOL_KEY.into()), ..loaded() };
        block_on(unload_device(target, &mut Network::default(), request, state, &mut Key(None)))
    };

    // Nothing is sent to a device its frames would not reach.
    let mut target = secure_target(true, Some(TOOL_KEY));
    target.interface_apdu = 33;

    assert_eq!(
        unload_secured(&mut target).result,
        Err(LoadError::InsufficientApduLength {
            available: 33,
            required: 34,
            restricted_by: ApduRestriction::Interface
        })
    );
    assert!(target.calls.is_empty());

    // A device left without a tool key is unloaded plainly, whatever the
    // way carries.
    let mut target = Fake::new(0x0012);
    target.interface_apdu = 15;

    let mut network = Network::default();
    unload(&catalog, &mut target, &mut network, DownloadOptions::APPLICATION).result.expect("the unload succeeds");
}

#[test]
fn an_application_unload_runs_the_mask_procedure_and_keeps_the_address() {
    let catalog = unload_catalog("");
    let mut target = Fake::new(0x0012);
    let mut network = Network::default();
    let outcome = unload(&catalog, &mut target, &mut network, DownloadOptions::APPLICATION);
    outcome.result.expect("the unload succeeds");

    // The procedure's disconnect leaves the task's connection open; the
    // task closes it.
    assert_eq!(target.calls, ["credential plain", "connect", "disconnect"]);
    assert!(network.calls.is_empty());
    assert!(!outcome.state.application_program_loaded && !outcome.state.parameters_loaded);
    assert!(outcome.state.individual_address_loaded);
}

#[test]
fn a_device_with_a_serial_number_is_readdressed_by_it_on_the_procedures_connection() {
    let catalog = unload_catalog(SERIAL_RESOURCE);
    let mut target = Fake::new(0x0012);
    target.properties.insert((0, 11), vec![0x00, 0xFA, 1, 2, 3, 4]);

    let mut network = Network::default();
    let options = DownloadOptions::APPLICATION | DownloadOptions::NETWORK_CONFIGURATION;
    let outcome = unload(&catalog, &mut target, &mut network, options);
    outcome.result.expect("the unload succeeds");

    assert_eq!(target.calls, ["credential plain", "connect", "read Index(0) pid 11", "disconnect"]);
    assert_eq!(network.calls, ["write 15.15.255 by serial"]);
    assert!(!outcome.state.individual_address_loaded);
}

#[test]
fn an_unloaded_address_goes_back_through_couplers_opened_for_ordinary_broadcasts() {
    let catalog = unload_catalog(SERIAL_RESOURCE);
    let mut target = Fake::new(0x0012);
    target.properties.insert((0, 11), vec![0x00, 0xFA, 1, 2, 3, 4]);

    let mut network = Network::default();
    let path = CommunicationPath { couplers: vec![path_coupler(RF_COUPLER, Medium::Tp1, Medium::Rf, true)] };
    let options = DownloadOptions::APPLICATION | DownloadOptions::NETWORK_CONFIGURATION;
    let outcome = unload_over(&catalog, &mut target, &mut network, options, &path);
    outcome.result.expect("the unload succeeds");

    assert_eq!(network.calls, ["open 1.1.0 Some(Broadcast)", "write 15.15.255 by serial", "close"]);
}

#[test]
fn a_device_without_a_serial_number_is_readdressed_in_programming_mode_and_restarted() {
    let catalog = unload_catalog(PROGRAMMING_MODE_RESOURCE);
    let mut target = Fake::new(0x0012);
    let mut network = Network { programming: vec![FACTORY], ..Default::default() };
    let options = DownloadOptions::APPLICATION | DownloadOptions::NETWORK_CONFIGURATION;
    let outcome = unload(&catalog, &mut target, &mut network, options);
    outcome.result.expect("the unload succeeds");

    // Programming mode is bit 0 of the BCU status byte, bit 7 its parity.
    assert_eq!(target.calls, ["credential plain", "connect", "read 0x60 1", "write 0x60 81", "disconnect"]);
    assert_eq!(network.calls, ["write 15.15.255", "restart 15.15.255", "scan"]);
}

#[test]
fn programming_mode_is_switched_on_as_the_mask_realises_it_or_not_at_all() {
    let readdress = |resources: &str| {
        let catalog = unload_catalog(resources);
        let mut target = Fake::new(0x0012);
        target.properties.insert((0, 54), vec![0]);
        let mut network = Network { programming: vec![FACTORY], ..Default::default() };
        let options = DownloadOptions::APPLICATION | DownloadOptions::NETWORK_CONFIGURATION;
        let outcome = unload(&catalog, &mut target, &mut network, options);

        (outcome.result, target.calls)
    };

    // A mask that realises the mode as a property has it written there.
    let (result, calls) = readdress(
        r#"<Resource Name="ProgrammingMode" Access="remote">
          <Location AddressSpace="SystemProperty" InterfaceObjectRef="0" PropertyID="54" StartAddress="0"/>
          <ResourceType Length="1" Flavour="ProgrammingMode_Prop"/>
          <AccessRights Read="Runtime" Write="Configuration"/></Resource>"#,
    );
    result.expect("the unload succeeds");
    assert_eq!(calls, ["credential plain", "connect", "write Index(0) pid 54[1] 01", "disconnect"]);

    // A mask that names no realisation leaves nothing to switch, and the
    // device cannot be readdressed without its serial number.
    let (result, calls) = readdress("");
    assert!(matches!(result, Err(LoadError::Unsupported(_))), "{result:?}");
    assert!(!calls.iter().any(|call| call.starts_with("write")), "{calls:?}");
}

/// The programming mode switch writes the mode where the mask realises it
/// and nothing else, and switching off a mode the mask has no place for
/// does nothing.
#[test]
fn the_programming_mode_switch_writes_only_the_mode() {
    let switch = |resources: &str, on: bool| {
        let catalog = unload_catalog(resources);
        let configured = device(&catalog);
        let mut target = Fake::new(0x0012);
        target.properties.insert((0, 54), vec![0]);
        let request = TaskRequest::new(&configured, &catalog, &DIRECT);
        let outcome =
            block_on(DeviceLink::new(&mut target, request).perform(ProgrammingMode::new(on, &mut Key(None)), loaded()));

        (outcome.result, outcome.state, target.calls)
    };

    // Bit 0 of the status octet, with bit 7 keeping its parity even.
    let (result, state, calls) = switch(PROGRAMMING_MODE_RESOURCE, true);
    result.expect("the switch succeeds");
    assert_eq!(calls, ["credential plain", "connect", "read 0x60 1", "write 0x60 81", "disconnect"]);
    assert_eq!(state, loaded(), "nothing on record changes");

    // The property holds the mode alone.
    let property = r#"<Resource Name="ProgrammingMode" Access="remote">
      <Location AddressSpace="SystemProperty" InterfaceObjectRef="0" PropertyID="54" StartAddress="0"/>
      <ResourceType Length="1" Flavour="ProgrammingMode_Prop"/>
      <AccessRights Read="Runtime" Write="Configuration"/></Resource>"#;
    let (result, _, calls) = switch(property, false);
    result.expect("the switch succeeds");
    assert_eq!(calls, ["credential plain", "connect", "write Index(0) pid 54[1] 00", "disconnect"]);

    // A mask without a place for the mode has none to switch off, and
    // cannot have it switched on.
    let (result, _, calls) = switch("", false);
    result.expect("there is nothing to switch off");
    assert!(!calls.iter().any(|call| call.starts_with("write")), "{calls:?}");

    let (result, _, _) = switch("", true);
    assert!(matches!(result, Err(LoadError::Unsupported(_))), "{result:?}");
}

#[test]
fn a_reset_to_the_ex_factory_state_leaves_no_tool_key_and_a_factory_reset_no_address() {
    let catalog = unload_catalog(SERIAL_RESOURCE);
    let configured = secure_device(&catalog, true);
    let unload_secure = |options| {
        let mut target = secure_target(true, Some(TOOL_KEY));
        let mut network = Network::default();
        let request = UnloadRequest {
            device: &configured,
            master_data: &catalog,
            options,
            access_key: None,
            path: &DIRECT,
            local: None,
        };
        let state = DeviceProgrammingState {
            loaded_key: LoadedKey::Key(TOOL_KEY.into()),
            serial_number: Some(SERIAL),
            ..loaded()
        };
        let outcome = block_on(unload_device(&mut target, &mut network, request, state, &mut Key(None)));
        outcome.result.clone().expect("the unload succeeds");
        (target.calls, network.calls, outcome.state)
    };

    // The factory reset returned the address and the key: the address is
    // not written again, and the key and the serial number are forgotten.
    let (calls, network, state) = unload_secure(DownloadOptions::APPLICATION | DownloadOptions::NETWORK_CONFIGURATION);

    assert!(calls.contains(&"master reset 2".to_string()), "{calls:?}");
    assert!(network.is_empty(), "{network:?}");
    assert!(!state.individual_address_loaded);
    assert_eq!(state.loaded_key, LoadedKey::None);
    assert_eq!(state.serial_number, None);

    // A reset that keeps the address returns the key too, but not the
    // security mode: the device's key is unknown, and it is still the
    // device the project knows.
    let (calls, _, state) = unload_secure(DownloadOptions::APPLICATION);

    assert!(calls.contains(&"master reset 7".to_string()), "{calls:?}");
    assert!(state.individual_address_loaded);
    assert_eq!(state.loaded_key, LoadedKey::Unknown);
    assert_eq!(state.serial_number, Some(SERIAL));
}

#[test]
fn a_mask_procedure_that_resets_the_address_leaves_nothing_to_readdress() {
    let catalog = unload_catalog(SERIAL_RESOURCE);
    let xml = MASTER_DATA.replace("{features}", "").replace("{resources}", SERIAL_RESOURCE).replace(
        "</Procedures>",
        r#"<Procedure ProcedureType="Unload" ProcedureSubType="all" Access="remote">
            <LdCtrlConnect />
            <LdCtrlMasterReset EraseCode="3" ChannelNumber="0" />
          </Procedure>
        </Procedures>"#,
    );
    let resetting: Arc<MasterData> = Arc::new(xml.parse().expect("fixture Master Data parses"));
    let options = DownloadOptions::APPLICATION | DownloadOptions::NETWORK_CONFIGURATION;

    let mut target = Fake::new(0x0012);
    target.properties.insert((0, 11), vec![0x00, 0xFA, 1, 2, 3, 4]);

    let mut network = Network::default();
    let outcome = unload(&resetting, &mut target, &mut network, options);
    outcome.result.expect("the unload succeeds");

    assert!(target.calls.contains(&"master reset 3".to_string()), "{:?}", target.calls);
    assert!(network.calls.is_empty(), "{:?}", network.calls);
    assert!(!outcome.state.individual_address_loaded);

    // The same mask without the reset is readdressed by the task.
    let mut target = Fake::new(0x0012);
    target.properties.insert((0, 11), vec![0x00, 0xFA, 1, 2, 3, 4]);

    let mut network = Network::default();
    unload(&catalog, &mut target, &mut network, options).result.expect("the unload succeeds");

    assert_eq!(network.calls, ["write 15.15.255 by serial"]);
}

/// The unload of the address of an IP device whose IP parameter object, at
/// index 1, holds `additional` individual addresses, through an interface
/// sending from `interface`.
fn unload_ip_device(additional: Option<&[u8]>, interface: IndividualAddress) -> (Vec<String>, LoadOutcome) {
    let catalog: Arc<MasterData> =
        Arc::new(as_ip(&unload_master_data(PROGRAMMING_MODE_RESOURCE)).parse().expect("fixture Master Data parses"));
    let product = ProductData::from_mtxml_str(
        &as_ip(PRODUCT).replace("{options}", "").replace("{secure}", r#" IPConfig="Tool""#),
    )
    .expect("fixture product parses")
    .bind_master_data(Arc::clone(&catalog))
    .expect("fixture document binds");

    let mut installation = InstallationConfiguration::new(IndividualAddress::new(1, 1, 23));
    installation.topology.ip = Some(crate::provider::ToolManagedIpConfiguration::new(
        zweidraehte_project::ProjectInstallationId::new(1, 1).expect("in range"),
        zweidraehte_project::IpAssignment::AutomaticDhcp,
        [224, 0, 23, 12],
        16,
    ));

    let configured =
        Device::new(&product, installation, &EncodedConfiguration::default(), ResolvedKeyMaterial::default())
            .expect("fixture device normalizes");
    let mut target = Fake::new(0x5012);
    target.interface_address = Some(interface);
    target.properties.insert((0, 1), vec![0, 0]);
    target.properties.insert((1, 1), vec![0, 11]);

    if let Some(additional) = additional {
        target.properties.insert((1, 53), additional.to_vec());
    }

    let mut network = Network { programming: vec![FACTORY], ..Default::default() };
    let request = UnloadRequest {
        device: &configured,
        master_data: &catalog,
        options: DownloadOptions::APPLICATION | DownloadOptions::NETWORK_CONFIGURATION,
        access_key: None,
        path: &DIRECT,
        local: None,
    };
    let outcome = block_on(unload_device(&mut target, &mut network, request, loaded(), &mut Key(None)));
    (target.calls, outcome)
}

#[test]
fn an_ip_device_loses_its_additional_addresses_unless_the_tool_sends_from_one() {
    let tunnels = [0x11, 0x20, 0x11, 0x21];
    let clearing = "write Index(1) pid 53[1] ffffffff".to_string();

    let (calls, outcome) = unload_ip_device(Some(&tunnels), IndividualAddress::new(1, 1, 250));
    outcome.result.expect("the unload succeeds");

    assert!(calls.contains(&clearing), "{calls:?}");

    // The tool reaches the bus through this device's tunnel 1.1.33.
    let (calls, outcome) = unload_ip_device(Some(&tunnels), IndividualAddress::new(1, 1, 33));
    outcome.result.expect("the unload succeeds");

    assert!(!calls.contains(&clearing), "{calls:?}");

    // A device that reports none is unloaded all the same.
    let (calls, outcome) = unload_ip_device(None, IndividualAddress::new(1, 1, 250));
    outcome.result.expect("the unload succeeds");

    assert!(!calls.iter().any(|call| call.starts_with("write Index(1)")), "{calls:?}");
    assert!(!outcome.state.individual_address_loaded);
}

/// Callbacks that decline every decision and keep each stage.
#[derive(Default)]
struct Stages(Vec<LoadStage>);

impl LoadCallbacks for Stages {
    fn progress(&mut self, stage: LoadStage) {
        self.0.push(stage);
    }

    async fn access_key(&mut self, _level: u8) -> Option<u32> {
        None
    }

    async fn confirm_full_download(&mut self) -> bool {
        false
    }

    async fn confirm_replacement(&mut self, _previous: [u8; 6], _current: [u8; 6]) -> Replacement {
        Replacement::Declined
    }

    async fn confirm_unexpected_key(&mut self) -> bool {
        false
    }

    async fn unload_conflicting_device(&mut self, _address: IndividualAddress) -> bool {
        false
    }
}

#[test]
fn a_load_reports_each_stage_and_each_control_of_its_procedure() {
    let catalog = catalog("", "");
    let mut stages = Stages::default();
    let outcome = load(&catalog, &mut Fake::new(0x0012), &mut stages);
    outcome.result.expect("the load succeeds");

    // The fixture procedure connects, writes the segment and disconnects.
    assert_eq!(stages.0, [
        LoadStage::Security,
        LoadStage::Connecting,
        LoadStage::Checking,
        LoadStage::Building,
        LoadStage::Executing { control: 0, of: 3, step: crate::ProcedureStep::Connect },
        LoadStage::Executing { control: 1, of: 3, step: crate::ProcedureStep::WriteMemory { address: 0x100, size: 4 } },
        LoadStage::Executing { control: 2, of: 3, step: crate::ProcedureStep::Disconnect },
    ]);
}

#[test]
fn a_plug_in_product_builds_no_application_download_but_still_unloads() {
    let catalog = catalog("", "");
    let device = device_with(&catalog, r#"<Extension EtsDownloadPlugin="vendor.download" />"#);
    let profile = crate::build::device_profile(&catalog, "MV-0012", &device).expect("the fixture mask resolves");

    let online = OnlineFacts::default();
    let input = |options| BuildInput {
        device: &device,
        profile: &profile,
        options,
        access: DeviceAccess::Remote,
        online: &online,
    };

    assert!(matches!(
        crate::build(&input(DownloadOptions::APPLICATION)),
        Err(crate::BuildError::Unprogrammable(crate::Unprogrammable::ManufacturerPlugin))
    ));
    assert!(crate::build::build_unload(&input(DownloadOptions::APPLICATION)).is_ok());
}

#[test]
fn a_property_based_device_that_does_not_say_how_wide_its_association_rows_are_gets_no_table() {
    // A property-based mask whose association rows may have two octets or
    // four: the device says which. It names its three group tables as
    // properties by the type of their object, as the System 300 mask does;
    // the builder writes them where the mask says.
    const ASSOCIATIONS: &str = r#"<Resource Name="GroupAddressTable" Access="remote">
      <Location AddressSpace="Property" InterfaceObjectRef="1" PropertyID="23" StartAddress="0"/>
      <ResourceType Length="2"/>
      <AccessRights Read="Runtime" Write="Configuration"/></Resource>
    <Resource Name="GroupAssociationTable" Access="remote">
      <Location AddressSpace="Property" InterfaceObjectRef="2" PropertyID="23" StartAddress="0"/>
      <ResourceType Length="2" Flavour="AssociationTable_SystemB"/>
      <AccessRights Read="Runtime" Write="Configuration"/></Resource>
    <Resource Name="GroupObjectTable" Access="remote">
      <Location AddressSpace="Property" InterfaceObjectRef="9" PropertyID="51" StartAddress="0"/>
      <ResourceType Length="6"/>
      <AccessRights Read="Runtime" Write="Configuration"/></Resource>"#;

    let xml = MASTER_DATA
        .replace("{features}", "")
        .replace("{resources}", ASSOCIATIONS)
        .replace(r#"ManagementModel="Bcu1""#, r#"ManagementModel="PropertyBased""#);
    let catalog: Arc<MasterData> = Arc::new(xml.parse().expect("fixture Master Data parses"));

    let device = device(&catalog);
    let profile = crate::build::device_profile(&catalog, "MV-0012", &device).expect("the fixture mask resolves");
    assert!(profile.may_have_4_byte_association_entries());

    let build = |online: OnlineFacts| {
        crate::build(&BuildInput {
            device: &device,
            profile: &profile,
            options: DownloadOptions::APPLICATION,
            access: DeviceAccess::Remote,
            online: &online,
        })
    };

    // A device that was asked and did not say.
    let unknown = build(OnlineFacts { association_entry_size_asked: true, ..Default::default() });
    assert!(matches!(unknown, Err(crate::BuildError::Unsupported(_))), "{unknown:?}");

    // One that said, either way.
    for size in [2, 4] {
        build(OnlineFacts {
            association_entry_size: Some(size),
            association_entry_size_asked: true,
            ..Default::default()
        })
        .expect("the tables are built");
    }

    // Without a device to ask, the rows are the narrow ones.
    build(OnlineFacts::default()).expect("the tables are built");
}

#[test]
fn a_system_b_device_nobody_asked_is_built_with_the_narrow_rows() {
    // A System B mask: its association rows may have two octets or four,
    // and only the device says which (03/05/01 §4.3.23).
    const ASSOCIATIONS: &str = r#"<Resource Name="GroupAssociationTable" Access="remote">
      <Location AddressSpace="RelativeMemory" InterfaceObjectRef="2" PropertyID="7" StartAddress="0"/>
      <ResourceType Length="2" Flavour="AssociationTable_SystemB"/>
      <AccessRights Read="Runtime" Write="Configuration"/></Resource>"#;

    let xml = MASTER_DATA
        .replace("{features}", "")
        .replace("{resources}", ASSOCIATIONS)
        .replace(r#"ManagementModel="Bcu1""#, r#"ManagementModel="SystemB""#);
    let catalog: Arc<MasterData> = Arc::new(xml.parse().expect("fixture Master Data parses"));

    let device = device(&catalog);
    let profile = crate::build::device_profile(&catalog, "MV-0012", &device).expect("the fixture mask resolves");
    assert!(profile.may_have_4_byte_association_entries());

    let build = |online: OnlineFacts| {
        crate::build(&BuildInput {
            device: &device,
            profile: &profile,
            options: DownloadOptions::APPLICATION,
            access: DeviceAccess::Remote,
            online: &online,
        })
    };

    // An offline build, which no device was asked for, assumes the narrow
    // rows; the project shows that width as assumed.
    let assumed = build(OnlineFacts::default()).expect("the tables are built");

    let narrow = build(OnlineFacts { association_entry_size: Some(2), ..Default::default() }).expect("built");
    assert_eq!(assumed.digest(), narrow.digest(), "the assumed rows are the narrow ones");

    // The fixture program links nothing, so the two widths build alike;
    // what each writes is tested where tables are formatted.
    build(OnlineFacts { association_entry_size: Some(4), ..Default::default() }).expect("a chosen width builds");

    // A device that was asked and did not say gets no table.
    let unknown = build(OnlineFacts { association_entry_size_asked: true, ..Default::default() });
    assert!(matches!(unknown, Err(crate::BuildError::Unsupported(_))), "{unknown:?}");
}

/// A comparison asks the width of the association rows before anything
/// else. What the device said is the project's to keep even where the
/// comparison fails afterwards.
#[test]
fn a_comparison_that_fails_keeps_the_association_width_the_device_said() {
    const ASSOCIATIONS: &str = r#"<Resource Name="GroupAssociationTable" Access="remote">
      <Location AddressSpace="RelativeMemory" InterfaceObjectRef="2" PropertyID="7" StartAddress="0"/>
      <ResourceType Length="2" Flavour="AssociationTable_SystemB"/>
      <AccessRights Read="Runtime" Write="Configuration"/></Resource>"#;

    let xml = MASTER_DATA
        .replace("{features}", "")
        .replace("{resources}", &format!("{ASSOCIATIONS}{PARTIAL_RESOURCES}"))
        .replace(r#"ManagementModel="Bcu1""#, r#"ManagementModel="SystemB""#);
    let catalog: Arc<MasterData> = Arc::new(xml.parse().expect("fixture Master Data parses"));
    let configured = parameterized(&catalog, "");

    // The device holds the configured program, and the table property of
    // its association object is four octets wide. It answers the reads
    // that find the program, then no more.
    let mut target = loaded_with(1, PROGRAM);
    target.properties.insert((2, 23), vec![0; 4]);
    target.reads_left = Some(2);

    let outcome = block_on(compare_device(
        &mut target,
        CompareRequest::new(&configured, &catalog, &DIRECT),
        &DeviceProgrammingState::default(),
    ));

    assert!(outcome.result.is_err(), "{:?}", outcome.result);
    assert_eq!(outcome.state.association_entry_size, Some(4));
}

/// The full procedure built for the fixture program on a new-style `0x0912`
/// coupler at 1.1.23 whose procedure loads its secondary router object,
/// with `topology`.
fn coupler_build(topology: crate::provider::TopologyConfiguration) -> (Vec<String>, crate::image::Image) {
    coupler_build_of(topology, "")
}

/// [`coupler_build`] for the program with further `attributes`.
fn coupler_build_of(
    topology: crate::provider::TopologyConfiguration,
    attributes: &str,
) -> (Vec<String>, crate::image::Image) {
    coupler_build_with(topology, attributes, |product| product)
}

/// Build the coupler fixture with [`coupler_build_of`] after applying `bind` to its
/// product hardware relation.
fn coupler_build_with(
    topology: crate::provider::TopologyConfiguration,
    attributes: &str,
    bind: impl FnOnce(ProductData) -> ProductData,
) -> (Vec<String>, crate::image::Image) {
    let xml = MASTER_DATA
        .replace("{features}", "")
        .replace("{resources}", "")
        .replace(r#"Id="MV-0012" MaskVersion="18""#, r#"Id="MV-0912" MaskVersion="2322""#)
        .replace("<LdCtrlConnect />", r#"<LdCtrlConnect /><LdCtrlLoad ObjType="6" Occurrence="1" />"#);
    let coupler_catalog: Arc<MasterData> = Arc::new(xml.parse().expect("fixture Master Data parses"));

    let product = ProductData::from_mtxml_str(
        &PRODUCT
            .replace("{options}", r#"<Options LineCoupler0912NewProgrammingStyle="true" />"#)
            .replace("{secure}", attributes)
            .replace("MV-0012", "MV-0912"),
    )
    .expect("fixture product parses")
    .bind_master_data(Arc::clone(&coupler_catalog))
    .expect("fixture document binds");
    let product = bind(product);

    let mut installation = InstallationConfiguration::new(IndividualAddress::new(1, 1, 23));
    installation.topology = topology;

    let device = Device::new(&product, installation, &EncodedConfiguration::default(), ResolvedKeyMaterial::default())
        .expect("fixture device normalizes");
    let profile =
        crate::build::device_profile(&coupler_catalog, "MV-0912", &device).expect("the fixture mask resolves");
    let built = crate::build(&BuildInput {
        device: &device,
        profile: &profile,
        options: DownloadOptions::APPLICATION | DownloadOptions::MEDIUM_CONFIGURATION,
        access: DeviceAccess::Remote,
        online: &OnlineFacts::default(),
    })
    .expect("the fixture builds");
    let procedure = built.procedure.expect("the fixture mask has a load procedure");
    (
        procedure.controls().iter().map(|control| format!("{:?}", control.as_record())).collect(),
        built.image.expect("a full download builds an image"),
    )
}

#[test]
fn a_segment_coupler_proves_its_manufacturer_runs_as_one_and_passes_its_sub_segment() {
    let segment = crate::provider::SegmentCouplerConfiguration { addresses: [23, 24, 200].into() };
    let topology = crate::provider::TopologyConfiguration { segment_coupler: Some(segment), ..Default::default() };
    let (controls, image) = coupler_build(topology);

    let compare = controls.iter().position(|control| control.contains("LdCtrlCompareProp")).expect("a compare");
    assert!(controls[compare - 1].contains("LdCtrlConnect"));
    assert!(controls[compare].contains("prop_id: 12") && controls[compare].contains("\"00FA\""));

    let load = controls.iter().position(|control| control.contains("LdCtrlLoad(")).expect("the router load");
    assert!(controls[load + 1].contains("prop_id: 59") && controls[load + 1].contains("occurrence: Some(0)"));
    assert!(controls[load + 2].contains("prop_id: 68") && controls[load + 2].contains("count: Some(32)"));

    let data = |location: crate::ResourceLocation| {
        image.iter().find(|segment| *segment.location() == location).expect("the image holds it").data().to_vec()
    };

    assert_eq!(data(crate::ResourceLocation::property(6, 0, 59, 0)), [0x02]);

    let mut filter = vec![0u8; 32];
    filter[2] = 0x80; // 23
    filter[3] = 0x01; // 24
    filter[25] = 0x01; // 200

    assert_eq!(data(crate::ResourceLocation::property(6, 1, 68, 0)), filter);
}

#[test]
fn a_segment_coupler_whose_program_names_a_hardware_type_proves_that_too() {
    let segment = crate::provider::SegmentCouplerConfiguration { addresses: [23].into() };
    let topology = crate::provider::TopologyConfiguration { segment_coupler: Some(segment), ..Default::default() };
    let (controls, _) = coupler_build_of(topology, r#" HardwareType="AAYAAAAE""#);

    let compare = controls.iter().position(|control| control.contains("LdCtrlCompareProp")).expect("a compare");

    assert!(controls[compare].contains("prop_id: 12"));
    assert!(controls[compare + 1].contains("prop_id: 78") && controls[compare + 1].contains("\"000600000004\""));
    assert!(!controls[compare + 2].contains("LdCtrlCompareProp"));
}

#[test]
fn a_tp1_coupler_on_a_device_address_without_a_sub_segment_runs_as_a_repeater() {
    let (controls, _) = coupler_build(crate::provider::TopologyConfiguration::default());

    assert!(!controls.iter().any(|control| control.contains("LdCtrlCompareProp")));

    let load = controls.iter().position(|control| control.contains("LdCtrlLoad(")).expect("the router load");
    assert!(controls[load + 1].contains("prop_id: 59") && controls[load + 1].contains("ResourceNotFound"));
}

// ================================================================================
// Security proxies
// ================================================================================

/// The fixture coupler's group filter table, 64 octets at 200h.
const FILTER_TABLE_RESOURCE: &str = r#"<Resource Name="GroupFilterTable" Access="remote">
  <Location AddressSpace="StandardMemory" StartAddress="512"/>
  <ResourceType Length="64"/><AccessRights Read="Runtime" Write="Configuration"/></Resource>"#;

/// What a build of the fixture as a secure-capable `0x0912` coupler at
/// `address` with `keys` does to its router objects (type 6) and to the
/// peers of its security object (type 17, PID 54): the controls as
/// `secure-only kind occurrence property start count data`, and the image.
///
/// The fixture's procedure sets the primary line configuration (PID 52)
/// itself, and the program holds up to two proxied groups and four peers.
fn proxy_build(address: IndividualAddress, keys: ResolvedKeyMaterial) -> (Vec<String>, crate::image::Image) {
    try_proxy_build(address, keys).expect("the fixture builds")
}

/// [`proxy_build`] that may be refused.
fn try_proxy_build(
    address: IndividualAddress,
    keys: ResolvedKeyMaterial,
) -> Result<(Vec<String>, crate::image::Image), crate::BuildError> {
    declared_coupler_build(address, keys, vec![zweidraehte_ets_files::schema::CouplerCapability::SecurityProxy])
}

/// The router object's controls and the image for a coupler whose hardware
/// declares `capabilities`. Its program has room for two proxied groups.
fn declared_coupler_build(
    address: IndividualAddress,
    keys: ResolvedKeyMaterial,
    capabilities: Vec<zweidraehte_ets_files::schema::CouplerCapability>,
) -> Result<(Vec<String>, crate::image::Image), crate::BuildError> {
    let xml = MASTER_DATA
        .replace("{features}", "")
        .replace("{resources}", FILTER_TABLE_RESOURCE)
        .replace(r#"Id="MV-0012" MaskVersion="18""#, r#"Id="MV-0912" MaskVersion="2322""#)
        .replace(
            "<LdCtrlConnect />",
            r#"<LdCtrlConnect /><LdCtrlWriteProp ObjType="6" PropId="52" InlineData="03" Verify="false" />"#,
        );
    let catalog: Arc<MasterData> = Arc::new(xml.parse().expect("fixture Master Data parses"));

    let product = ProductData::from_mtxml_str(
        &PRODUCT
            .replace("{options}", r#"<Options LineCoupler0912NewProgrammingStyle="true" />"#)
            .replace("{secure}", r#" IsSecureEnabled="true" MaxSecurityProxyGroupKeyTableEntries="2" MaxSecurityIndividualAddressEntries="4""#)
            .replace("MV-0012", "MV-0912"),
    )
    .expect("fixture product parses")
    .bind_master_data(Arc::clone(&catalog))
    .expect("fixture document binds")
    .bind_coupler_capabilities(capabilities);
    let device = Device::new(&product, InstallationConfiguration::new(address), &EncodedConfiguration::default(), keys)
        .expect("fixture device normalizes");
    let profile = crate::build::device_profile(&catalog, "MV-0912", &device).expect("the fixture mask resolves");
    let built = crate::build(&BuildInput {
        device: &device,
        profile: &profile,
        options: DownloadOptions::APPLICATION | DownloadOptions::MEDIUM_CONFIGURATION,
        access: DeviceAccess::Remote,
        online: &OnlineFacts::default(),
    })?;
    let procedure = built.procedure.expect("the fixture mask has a load procedure");

    let secure = |control: &crate::Control| if control.secure_only() { "secure" } else { "always" };
    let controls = procedure
        .controls()
        .iter()
        .filter_map(|control| match control.as_record()? {
            LoadControl::LdCtrlUnload(unload) if unload.obj_type == Some(6) => {
                Some(format!("{} unload", secure(control)))
            }
            LoadControl::LdCtrlLoad(load) if load.obj_type == Some(6) => Some(format!("{} load", secure(control))),
            LoadControl::LdCtrlWriteProp(write)
                if write.obj_type == Some(6) || (write.obj_type, write.prop_id) == (Some(17), 54) =>
            {
                Some(format!(
                    "{} write {} {} {} {} {}",
                    secure(control),
                    write.occurrence.unwrap_or(0),
                    write.prop_id,
                    write.start_element.unwrap_or(1),
                    write.count.unwrap_or(1),
                    write.inline_data.as_deref().unwrap_or("-"),
                ))
            }
            _ => None,
        })
        .collect();

    Ok((controls, built.image.expect("a full download builds an image")))
}

/// Key material of a device whose security is on, as a proxy for `groups`.
fn proxy_keys(groups: Vec<crate::provider::ProxiedGroup>) -> crate::provider::SecurityProxyConfig {
    crate::provider::SecurityProxyConfig::new(groups)
}

fn secured() -> ResolvedKeyMaterial {
    ResolvedKeyMaterial::default()
        .with_tool_key([0x55; 16])
        .with_application_security(crate::provider::SecurityConfig::new(Vec::new(), Vec::new(), Vec::new()))
}

#[test]
fn a_coupler_whose_hardware_is_no_security_proxy_gets_no_proxy_tables() {
    // The first version of a coupler can have the table's size in its program
    // and refuse the properties the table is written to.
    let (controls, _) =
        declared_coupler_build(IndividualAddress::new(1, 1, 0), secured(), Vec::new()).expect("the fixture builds");

    let of_a_proxy = |control: &&String| [" 80 ", " 81 ", " 82 "].iter().any(|property| control.contains(property));
    assert_eq!(controls.iter().filter(of_a_proxy).collect::<Vec<_>>(), Vec::<&String>::new());

    let (controls, _) = try_proxy_build(IndividualAddress::new(1, 1, 0), secured()).expect("the fixture builds");
    assert!(controls.iter().any(|control| control.contains(" 81 ")), "{controls:?}");
}

#[test]
fn a_security_proxy_is_given_the_groups_it_secures_and_checks_their_senders() {
    use crate::provider::{CouplerSide, ProxiedGroup};

    // Given out of order: the list is written in address order.
    let groups = vec![
        ProxiedGroup::new(
            zweidraehte_proto::address::GroupAddress([0x09, 0x02]),
            CouplerSide::Secondary,
            [0x22; 16],
            vec![(IndividualAddress::new(1, 1, 5), 7)],
        ),
        ProxiedGroup::new(
            zweidraehte_proto::address::GroupAddress([0x08, 0x01]),
            CouplerSide::Primary,
            [0x11; 16],
            Vec::new(),
        ),
    ];
    let keys = secured().with_security_proxy(proxy_keys(groups));
    let (controls, image) = proxy_build(IndividualAddress::new(1, 1, 0), keys);

    assert_eq!(controls, [
        // The product's own line configuration gives way: a proxy
        // sees every telegram.
        "always write 0 52 1 1 77",
        "secure unload",
        // The sender joins the security object's peers.
        "secure write 0 54 0 1 0000",
        "secure write 0 54 1 1 -",
        "secure load",
        "secure write 0 81 0 1 0000",
        "secure write 0 81 1 2 -",
        // Something to proxy: both firewalls on, on both objects.
        "secure write 0 80 1 1 00",
        "secure write 0 82 1 1 00",
        "secure write 1 80 1 1 00",
        "secure write 1 82 1 1 00",
    ]);

    let data = |location: crate::ResourceLocation| {
        image.iter().find(|segment| *segment.location() == location).expect("the image holds it").data().to_vec()
    };
    let mut rows = vec![0x08, 0x01];
    rows.extend([0x11; 16]);
    rows.push(0x83);
    rows.extend([0x09, 0x02]);
    rows.extend([0x22; 16]);
    rows.push(0x43);

    assert_eq!(data(crate::ResourceLocation::property(6, 0, 81, 0)), rows);
    assert_eq!(data(crate::ResourceLocation::property(17, 0, 54, 0)), [0x11, 0x05, 0, 0, 0, 0, 0, 7]);
}

#[test]
fn a_security_proxy_with_nothing_to_proxy_empties_its_list_and_opens_its_firewall() {
    let (controls, _) = proxy_build(IndividualAddress::new(1, 1, 0), secured());
    assert_eq!(controls, [
        "always write 0 52 1 1 77",
        "secure unload",
        "secure write 0 54 0 1 0000",
        "secure load",
        "secure write 0 81 0 1 0000",
        "secure write 0 80 1 1 01",
        "secure write 0 82 1 1 01",
        "secure write 1 80 1 1 01",
        "secure write 1 82 1 1 01",
    ]);
}

#[test]
fn the_installation_decides_a_proxys_firewall_where_it_says_so() {
    use crate::provider::ProxyFirewall;

    let firewall = ProxyFirewall { unicast: true, broadcast: false };
    let keys = secured().with_security_proxy(proxy_keys(Vec::new()).with_firewall(firewall));
    let (controls, _) = proxy_build(IndividualAddress::new(1, 1, 0), keys.clone());

    assert_eq!(controls[5..], [
        "secure write 0 80 1 1 00",
        "secure write 0 82 1 1 01",
        "secure write 1 80 1 1 00",
        "secure write 1 82 1 1 01"
    ]);

    // On a device address the coupler filters nothing and is no proxy: its
    // list stays alone, its line configuration is the product's, and the
    // firewall is still set as asked.
    let (controls, _) = proxy_build(IndividualAddress::new(1, 1, 23), keys);

    let firewall: Vec<_> =
        controls.iter().filter(|control| control.contains(" 80 ") || control.contains(" 82 ")).collect();

    assert_eq!(firewall, [
        "secure write 0 80 1 1 00",
        "secure write 0 82 1 1 01",
        "secure write 1 80 1 1 00",
        "secure write 1 82 1 1 01"
    ]);
    assert!(controls.contains(&"always write 0 52 1 1 03".to_owned()));
    assert!(!controls.iter().any(|control| control.contains(" 81 ")));
}

#[test]
fn a_security_proxy_cannot_take_more_groups_than_its_program_holds() {
    use crate::provider::{CouplerSide, ProxiedGroup};

    let groups = (1..=3u8)
        .map(|low| {
            ProxiedGroup::new(
                zweidraehte_proto::address::GroupAddress([0x08, low]),
                CouplerSide::Primary,
                [low; 16],
                Vec::new(),
            )
        })
        .collect();
    let keys = secured().with_security_proxy(proxy_keys(groups));

    // Three groups do not fit a list of two.
    assert!(matches!(
        try_proxy_build(IndividualAddress::new(1, 1, 0), keys),
        Err(crate::BuildError::TableOverflow { table: "security proxy group key" })
    ));
}

// ================================================================================
// Factory data
// ================================================================================

/// The fixture mask keeps its group object table at 200h.
const OBJECT_TABLE_RESOURCE: &str = r#"<Resource Name="GroupObjectTable" Access="remote">
  <Location AddressSpace="StandardMemory" StartAddress="512"/>
  <ResourceType Length="1"/><AccessRights Read="Runtime" Write="Configuration"/></Resource>"#;

/// Build the fixture for a device that leaves the factory with `factory`,
/// by a procedure that runs `controls` after its connect.
fn build_shipped(factory: crate::factory::FactoryImage, controls: &str) -> crate::Build {
    let xml = MASTER_DATA
        .replace("{features}", "")
        .replace("{resources}", OBJECT_TABLE_RESOURCE)
        .replace("<LdCtrlConnect />", &format!("<LdCtrlConnect />{controls}"));
    let catalog: Arc<MasterData> = Arc::new(xml.parse().expect("fixture Master Data parses"));
    let mut device = device(&catalog);
    device.applications[0].factory = Some(Arc::new(factory));

    let profile = crate::build::device_profile(&catalog, "MV-0012", &device).expect("the fixture mask resolves");
    crate::build(&BuildInput {
        device: &device,
        profile: &profile,
        options: DownloadOptions::APPLICATION,
        access: DeviceAccess::Remote,
        online: &OnlineFacts::default(),
    })
    .expect("the fixture builds")
}

fn factory_image(segments: Vec<crate::Segment>) -> crate::factory::FactoryImage {
    let mut image = crate::Image::new();

    for segment in segments {
        image.add(segment).expect("the fixture segments are apart");
    }

    crate::factory::FactoryImage { image, proof: crate::factory::FactoryProof::None }
}

#[test]
fn each_reset_to_factory_data_is_followed_by_what_it_brings_back() {
    use crate::procedure::InternalAction;

    let table = crate::Segment::unmasked(crate::ResourceLocation::standard_memory(0x200), vec![3, 0x11, 0x22, 0x33]);
    let parameters = crate::Segment::unmasked(crate::ResourceLocation::standard_memory(0x100), vec![1, 2, 9, 9]);
    let resets = r#"<LdCtrlMasterReset EraseCode="6" ChannelNumber="0" />
        <LdCtrlMasterReset EraseCode="5" ChannelNumber="0" />
        <LdCtrlMasterReset EraseCode="7" ChannelNumber="0" />
        <LdCtrlMasterReset EraseCode="2" ChannelNumber="0" />
        <LdCtrlMasterReset EraseCode="7" ChannelNumber="1" />"#;
    let built = build_shipped(factory_image(vec![table.clone(), parameters.clone()]), resets);

    // What follows each control: for a master reset its erase code and
    // channel, for the step after a reset the segments it brings back.
    let procedure = built.procedure.expect("the fixture mask has a load procedure");
    let steps: Vec<String> = procedure
        .controls()
        .iter()
        .filter_map(|control| match (control.as_record(), control.as_internal()) {
            (Some(LoadControl::LdCtrlMasterReset(reset)), _) => {
                Some(format!("reset {} on {}", reset.erase_code, reset.channel_number))
            }
            (_, Some(InternalAction::FactoryDataOptimization { erase_code, restored })) => {
                let starts: Vec<u32> = restored.segments.iter().map(|segment| segment.location().start()).collect();
                Some(format!("after {erase_code}: {starts:x?}"))
            }
            _ => None,
        })
        .collect();

    // The links are the object table, the parameters everything else. A
    // reset that keeps the factory data out of it, and one of a single
    // channel, bring nothing back.
    assert_eq!(steps, [
        "reset 6 on 0",
        "after 6: [200]",
        "reset 5 on 0",
        "after 5: [100]",
        "reset 7 on 0",
        "after 7: [100, 200]",
        "reset 2 on 0",
        "reset 7 on 1",
    ]);
}

#[test]
fn a_program_without_a_factory_image_resets_without_more() {
    let catalog = catalog("", "");
    let xml = MASTER_DATA
        .replace("{features}", "")
        .replace("{resources}", "")
        .replace("<LdCtrlConnect />", r#"<LdCtrlConnect /><LdCtrlMasterReset EraseCode="7" ChannelNumber="0" />"#);
    let with_reset: Arc<MasterData> = Arc::new(xml.parse().expect("fixture Master Data parses"));

    let device = device(&catalog);
    let profile = crate::build::device_profile(&with_reset, "MV-0012", &device).expect("the fixture mask resolves");
    let built = crate::build(&BuildInput {
        device: &device,
        profile: &profile,
        options: DownloadOptions::APPLICATION,
        access: DeviceAccess::Remote,
        online: &OnlineFacts::default(),
    })
    .expect("the fixture builds");
    let procedure = built.procedure.expect("the fixture mask has a load procedure");

    assert!(procedure.controls().iter().all(|control| control.as_internal().is_none()));
}

#[test]
fn a_property_the_procedure_writes_starts_from_what_the_factory_left_there() {
    // A product that brings its own procedure, with one property write.
    let location = crate::ResourceLocation::system_property(0, 200, 0);
    let procedure = r#"<LoadProcedures><LoadProcedure><LdCtrlConnect />
        <LdCtrlDeclarePropDesc ObjIdx="0" PropId="200" PropType="PDT_UNSIGNED_CHAR" MaxElements="6"
            ReadAccess="0" WriteAccess="0" Writable="true" />
        <LdCtrlWriteProp ObjIdx="0" PropId="200" StartElement="1" Count="4" Verify="false" />
        <LdCtrlDisconnect /></LoadProcedure></LoadProcedures>"#;
    let catalog = catalog("", "");
    let segment = |shipped: crate::factory::FactoryImage| {
        let product = ProductData::from_mtxml_str(
            &PRODUCT
                .replace("DefaultProcedure", "ProductProcedure")
                .replace("{options}", procedure)
                .replace("{secure}", ""),
        )
        .expect("fixture product parses")
        .bind_master_data(Arc::clone(&catalog))
        .expect("fixture document binds");
        let mut device = Device::new(
            &product,
            InstallationConfiguration::new(IndividualAddress::new(1, 1, 23)),
            &EncodedConfiguration::default(),
            ResolvedKeyMaterial::default(),
        )
        .expect("fixture device normalizes");
        device.applications[0].factory = Some(Arc::new(shipped));

        let profile = crate::build::device_profile(&catalog, "MV-0012", &device).expect("the fixture mask resolves");
        let built = crate::build(&BuildInput {
            device: &device,
            profile: &profile,
            options: DownloadOptions::APPLICATION,
            access: DeviceAccess::Remote,
            online: &OnlineFacts::default(),
        })
        .expect("the fixture builds");
        let image = built.image.expect("a full download builds an image");
        let index = image.find(&location).expect("the written property has a segment");
        let segment = image.get(index).expect("found segments exist");
        (segment.data().to_vec(), segment.mask().map(<[u8]>::to_vec))
    };

    // Six octets from the factory under a write of four: the segment is
    // as long as the factory data, and none of it is the image's own yet.
    let shipped = factory_image(vec![crate::Segment::unmasked(location, vec![1, 2, 3, 4, 5, 6])]);
    assert_eq!(segment(shipped), (vec![1, 2, 3, 4, 5, 6], Some(vec![0; 6])));

    // Factory data elsewhere leaves zeros.
    let elsewhere = crate::ResourceLocation::system_property(0, 201, 0);
    let shipped = factory_image(vec![crate::Segment::unmasked(elsewhere, vec![1, 2, 3, 4, 5, 6])]);
    assert_eq!(segment(shipped), (vec![0; 4], Some(vec![0; 4])));
}

// ================================================================================
// RF retransmitters
// ================================================================================

/// The property writes of the RF medium object (type 19) that a build of
/// the fixture on an RF mask makes, as `property data handlers`, and
/// whether the last of them comes right before the disconnect.
fn rf_writes(retransmitter: Option<bool>) -> (Vec<String>, bool) {
    rf_writes_of(|device| device.topology.rf_retransmitter = retransmitter)
}

/// The same of the fixture's device as `configure` leaves it.
fn rf_writes_of(configure: impl FnOnce(&mut Device)) -> (Vec<String>, bool) {
    let controls = rf_controls_of(configure);
    let writes = |control: &&String| !control.starts_with("tolerate") && *control != "disconnect";
    let last = controls.iter().rposition(|control| writes(&control));
    let before_disconnect = last.is_some_and(|last| controls[last + 1] == "disconnect");
    (controls.iter().filter(writes).cloned().collect(), before_disconnect)
}

/// The RF medium object's writes, the tolerances declared between them
/// and the disconnects of such a build, in the procedure's order.
fn rf_controls_of(configure: impl FnOnce(&mut Device)) -> Vec<String> {
    let xml = MASTER_DATA.replace("{features}", "").replace("{resources}", "").replace("MT-0", "MT-2");
    let catalog: Arc<MasterData> = Arc::new(xml.parse().expect("fixture Master Data parses"));
    let mut device = device(&catalog);
    configure(&mut device);

    let profile = crate::build::device_profile(&catalog, "MV-0012", &device).expect("the fixture mask resolves");
    let built = crate::build(&BuildInput {
        device: &device,
        profile: &profile,
        options: DownloadOptions::APPLICATION | DownloadOptions::MEDIUM_CONFIGURATION,
        access: DeviceAccess::Remote,
        online: &OnlineFacts::default(),
    })
    .expect("the fixture builds");
    let procedure = built.procedure.expect("the fixture mask has a load procedure");
    let controls = procedure.controls();

    let rf = |control: &crate::Control| match control.as_record() {
        // A write without data of its own takes its rows from the image.
        Some(LoadControl::LdCtrlWriteProp(write)) if write.obj_type == Some(19) && write.inline_data.is_none() => {
            Some(format!("{} rows {}", write.prop_id, write.count.unwrap_or(0)))
        }
        // A write of element 0 sets the length of a table.
        Some(LoadControl::LdCtrlWriteProp(write)) if write.obj_type == Some(19) => Some(format!(
            "{}{} {} {}",
            write.prop_id,
            if write.start_element == Some(0) { " length" } else { "" },
            write.inline_data.as_deref().unwrap_or_default(),
            write.on_errors.len()
        )),
        _ => None,
    };
    let named = |control: &crate::Control| match control.as_internal() {
        Some(crate::procedure::InternalAction::Tolerate { failure, tolerated, .. }) => {
            Some(format!("tolerate {failure:?} {tolerated}"))
        }
        _ if control.is_disconnect() => Some("disconnect".to_owned()),
        _ => rf(control),
    };
    controls.iter().filter_map(named).collect()
}

#[test]
fn hardware_that_can_retransmit_rf_frames_is_told_whether_it_does() {
    // Every full load announces the device type first (property 51).
    // Hardware that cannot retransmit is told nothing more.
    assert_eq!(rf_writes(None).0, ["51 00 1"]);

    // Told not to, a device may lack the switch; told to, it must have it.
    assert_eq!(rf_writes(Some(false)), (vec!["51 00 1".to_owned(), "57 00 1".to_owned()], true));
    assert_eq!(rf_writes(Some(true)), (vec!["51 00 1".to_owned(), "57 01 0".to_owned()], true));
}

// ================================================================================
// RF Multi
// ================================================================================

/// Verify that the RF Multi coupling-mode write follows the router-object load for
/// an RF media coupler with the required hardware capability.
#[test]
fn an_rf_multi_media_coupler_is_told_to_couple_in_rf_multi() {
    use zweidraehte_ets_files::schema::{CouplerCapability, RfCapabilities, RfReception, RfTransmission};

    let on_rf = || crate::provider::TopologyConfiguration {
        domain_address: Some(zweidraehte_project::DomainAddress::Rf([1, 2, 3, 4, 5, 6])),
        ..Default::default()
    };

    let multi = RfCapabilities {
        receives: Some(RfReception::ReadyFast),
        sends: Some(RfTransmission::ReadyFastSlow),
        multi_program: true,
        coupler: false,
    };
    let switch = |topology, capabilities: Vec<CouplerCapability>, rf: RfCapabilities| {
        let (controls, _) = coupler_build_with(topology, "", |product| {
            product.bind_coupler_capabilities(capabilities).bind_hardware_rf(rf)
        });
        let at = controls.iter().position(|control| control.contains("prop_id: 78"))?;

        assert!(controls[at].contains("obj_type: Some(19)") && controls[at].contains(r#"inline_data: Some("01")"#));

        Some(controls[at - 1].contains("LdCtrlLoad("))
    };
    let media_coupler = vec![CouplerCapability::RfReady, CouplerCapability::RfMultiFast];
    assert_eq!(switch(on_rf(), media_coupler.clone(), multi), Some(true));

    // One that sends RF Ready frames only, one on another medium, and a
    // coupler that declares no RF capability are told nothing.
    let ready = RfCapabilities { sends: Some(RfTransmission::Ready), ..multi };
    assert_eq!(switch(on_rf(), media_coupler.clone(), ready), None);
    assert_eq!(switch(Default::default(), media_coupler, multi), None);
    assert_eq!(switch(on_rf(), vec![CouplerCapability::SegmentCoupler], multi), None);
}

/// Verify the product-defined RF Multi configuration, including device type, empty
/// tables, continued Ready-frame reception, and disabling the third fast channel.
#[test]
fn an_rf_multi_program_gets_the_writes_of_an_rf_multi_device() {
    use zweidraehte_ets_files::schema::{RfCapabilities, RfReception};

    let multi = RfCapabilities { multi_program: true, ..Default::default() };
    let (writes, before_disconnect) = rf_writes_of(|device| device.rf = multi);

    // The type is announced without the tolerance an RF Ready device
    // gets, and only the two tables of a slow resender may be missing.
    assert_eq!(writes, ["51 01 0", "92 00 0", "93 length 0000 1", "94 length 0000 1"]);
    assert!(before_disconnect);

    // The channel write alone may be answered "value void", by a device
    // that has no third fast channel.
    let tolerances = rf_controls_of(|device| device.rf = multi);
    let channel = tolerances.iter().position(|control| control.starts_with("92 ")).expect("the channel write");
    assert_eq!(tolerances[channel - 1..=channel + 1], [
        "tolerate ValueVoid true",
        "92 00 0",
        "tolerate ValueVoid false"
    ]);
    assert_eq!(tolerances.iter().filter(|control| control.starts_with("tolerate")).count(), 2);

    // A slow resender has both of its tables and gets their rows behind
    // the emptying, which it then has to take. One table alone repeats
    // nothing.
    let devices = [IndividualAddress::new(1, 1, 9), IndividualAddress::new(1, 1, 2)];
    let group = zweidraehte_proto::address::GroupAddress::from_three_level(0, 0, 1);
    let repeating = |device: &mut Device| {
        device.rf = multi;
        device.topology.rf_multi.ready_devices = devices.into_iter().collect();
        device.topology.rf_multi.slowly_repeated.insert(group, 1 << 2);
    };

    assert_eq!(rf_writes_of(repeating).0, [
        "51 01 0",
        "92 00 0",
        "93 length 0000 0",
        "94 length 0000 0",
        "93 rows 2",
        "94 rows 1"
    ]);

    let half = |device: &mut Device| {
        device.rf = multi;
        device.topology.rf_multi.ready_devices = devices.into_iter().collect();
    };

    assert_eq!(rf_writes_of(half).0, writes);

    // An RF Ready device of the same program is loaded as its program
    // says, and a project has nothing to add to that.
    let ready = RfCapabilities { receives: Some(RfReception::Ready), ..multi };
    assert_eq!(rf_writes_of(|device| device.rf = ready).0, writes);
}

/// Record address-download requests using the supplied RF capabilities. Optionally
/// expose an RF Medium object at index 1.
fn address_download_calls(rf: zweidraehte_ets_files::schema::RfCapabilities, has_rf_medium: bool) -> Vec<String> {
    let catalog = catalog("", PROGRAMMING_MODE_RESOURCE);
    let mut configured = device(&catalog);
    configured.rf = rf;

    let mut network = Network { programming: vec![FACTORY], ..Default::default() };
    let mut target = Fake::new(0x0012);
    target.memory.insert(0x60, 0x81);
    target.properties.insert((0, 1), vec![0, 0]);

    if has_rf_medium {
        target.properties.insert((1, 1), vec![0, 19]);
        target.properties.insert((1, 51), vec![0]);
        target.properties.insert((1, 88), vec![1]);
    }

    let request = LoadRequest {
        device: &configured,
        master_data: &catalog,
        options: DownloadOptions::individual_address() | DownloadOptions::SERIAL_NUMBER_AND_ADDRESS_VALID,
        access_key: None,
        local: Domain::new(Medium::Tp1, None),
        path: &DIRECT,
        ip_routing: false,
        local_address: None,
    };
    let outcome = block_on(load_device(&mut target, &mut network, request, Default::default(), &mut NoCallbacks));
    outcome.result.expect("the address loads");
    target.calls
}

/// Verify that RF Multi type selection and Ready-frame reception are configured on a
/// separate connection before the address configuration session.
#[test]
fn the_device_of_an_rf_multi_program_is_made_one_before_it_is_configured() {
    use zweidraehte_ets_files::schema::{RfCapabilities, RfReception};

    // Any other program's device is told nothing.
    assert_eq!(address_download_calls(RfCapabilities::default(), true), [
        "credential plain",
        "connect",
        "restart",
        "disconnect"
    ]);

    // An RF Multi device confirms its restart, whatever its mask says.
    let session = ["credential plain", "connect", "master reset 1", "disconnect"];

    let multi = RfCapabilities { multi_program: true, ..Default::default() };
    let told = address_download_calls(multi, true);
    assert_eq!(told[..7], [
        "credential plain",
        "connect",
        "read Index(0) pid 1",
        "read Index(1) pid 1",
        "write Index(1) pid 51[1] 01",
        "write Index(1) pid 88[1] 00",
        "disconnect",
    ]);
    assert_eq!(told[7..], session);

    // A device without an RF medium object cannot be told, and is
    // configured all the same.
    let untold = address_download_calls(multi, false);
    assert_eq!(untold[..5], [
        "credential plain",
        "connect",
        "read Index(0) pid 1",
        "read Index(1) pid 1",
        "disconnect"
    ]);
    assert_eq!(untold[5..], session);

    // A slow receiver is woken for the telling and not let go behind it:
    // the session follows at once, and wakes it again.
    let slow = RfCapabilities { receives: Some(RfReception::Slow), ..multi };
    let woken = address_download_calls(slow, true);
    assert_eq!(woken[0], "fast reception 30 plain");
    assert_eq!(woken[8..], [
        "fast reception 30 plain",
        "credential plain",
        "connect",
        "master reset 1",
        "disconnect",
        "fast reception 5 plain"
    ]);
}

// ================================================================================
// A media coupler on the way
// ================================================================================

/// Record target traffic and media-coupler commands around the connections opened by
/// `connect`. Place the device on RF behind [`RF_COUPLER`].
fn told_around_connections(
    rf: zweidraehte_ets_files::schema::RfCapabilities,
    multi_coupler: bool,
    tells_for_task: bool,
    connect: impl FnOnce(&mut link::DeviceLink<'_, Fake>),
) -> Vec<String> {
    let catalog = catalog("", "");
    let mut device = device(&catalog);
    device.rf = rf;
    device.topology.domain_address = Some(zweidraehte_project::DomainAddress::Rf([1, 2, 3, 4, 5, 6]));

    let mut coupler = path_coupler(RF_COUPLER, Medium::Tp1, Medium::Rf, true);
    coupler.features.rf_multi = multi_coupler;

    let couplers = [coupler];
    let path = CommunicationPath { couplers: couplers.to_vec() };
    let mut target = Fake::new(0x0012);
    target.rf_multi_couplers = multi_coupler;

    let mut bounded = link_past(&mut target, &path, &catalog, &device, crate::access::Tool::along(&couplers));

    if !tells_for_task {
        bounded.tell_per_connection_only();
    }

    connect(&mut bounded);
    target.calls.into_iter().filter(|call| !call.starts_with("credential")).collect()
}

/// Verify that a tool on another medium configures the RF coupler's transmit format
/// before opening transport connections to the device.
#[test]
fn a_media_coupler_is_told_how_to_send_before_a_tasks_connections() {
    use zweidraehte_ets_files::schema::{RfCapabilities, RfReception, RfTransmission};

    let connections = |bounded: &mut link::DeviceLink<'_, Fake>| {
        // What a task asks without a transport connection, its own
        // connection, and one more.
        for connectionless in [true, false, false] {
            block_on(bounded.connect(connectionless, &Credential::Plain)).expect("the device connects");
            block_on(bounded.disconnect()).expect("the connection closes");
        }
    };
    let one = |bounded: &mut link::DeviceLink<'_, Fake>| {
        block_on(bounded.connect(false, &Credential::Plain)).map(|_| ()).unwrap_or(());
    };

    let ready = RfCapabilities {
        receives: Some(RfReception::Ready),
        sends: Some(RfTransmission::Ready),
        multi_program: false,
        coupler: false,
    };
    let fast = RfCapabilities { receives: Some(RfReception::ReadyFast), multi_program: true, ..ready };
    let slow = RfCapabilities { receives: Some(RfReception::Slow), multi_program: true, ..ready };
    let told = |frames: &str| format!("coupler 1.1.0 frames Some({frames}) None");
    let (ready_frames, fast_frames, slow_frames) = (told("Ready"), told("Fast"), told("Slow"));

    // An RF Ready device behind a plain coupler: the coupler is asked for
    // RF Ready frames before each connection and may say that it has no
    // such control. The task has nothing to add.
    let once = [ready_frames.as_str(), "connect", "disconnect"];
    assert_eq!(told_around_connections(ready, false, true, connections), [once, once, once].concat());

    // An RF Multi coupler is told for the task too, once, before the
    // task's own connection.
    let twice = [ready_frames.as_str(), ready_frames.as_str(), "connect", "disconnect"];
    assert_eq!(told_around_connections(ready, true, true, connections), [&once[..], &twice[..], &once[..]].concat());

    // A slow receiver hears slow frames; the command that wakes it goes
    // out fast, and the coupler is left sending fast for the connection.
    assert_eq!(told_around_connections(slow, true, true, one), [
        slow_frames.as_str(),
        slow_frames.as_str(),
        fast_frames.as_str(),
        "fast reception 30 plain",
        fast_frames.as_str(),
        "connect"
    ]);

    // A comparison reads the device as a load left the coupler: it tells
    // it per connection only.
    assert_eq!(told_around_connections(fast, true, false, one), [fast_frames.as_str(), "connect"]);

    // A coupler without the control cannot be asked for anything but RF
    // Ready frames: the connection is not opened.
    assert_eq!(told_around_connections(fast, false, true, one), [fast_frames.as_str()]);
}

/// Verify the tool-side coupler configuration for a wired target. An RF Ready
/// interface needs Ready frames in both directions from an RF Multi coupler,
/// including for comparison tasks.
#[test]
fn the_tools_own_media_coupler_is_told_before_a_tasks_connection_to_a_wired_device() {
    let catalog = catalog("", "");
    let told = |multi: bool, tells_for_task: bool, on_rf: bool| {
        let mut device = device(&catalog);

        if on_rf {
            device.topology.domain_address = Some(zweidraehte_project::DomainAddress::Rf([1, 2, 3, 4, 5, 6]));
        }

        let mut own = path_coupler(RF_COUPLER, Medium::Tp1, Medium::Rf, false);
        own.features.rf_multi = multi;

        let couplers = [own];
        let path = CommunicationPath { couplers: couplers.to_vec() };
        let mut target = Fake::new(0x0012);
        target.rf_multi_couplers = multi;

        let mut bounded = link_past(&mut target, &path, &catalog, &device, crate::access::Tool::along(&couplers));

        if !tells_for_task {
            bounded.tell_per_connection_only();
        }

        for connectionless in [true, false, false] {
            block_on(bounded.connect(connectionless, &Credential::Plain)).expect("the device connects");
            block_on(bounded.disconnect()).expect("the connection closes");
        }

        target.calls.into_iter().filter(|call| !call.starts_with("credential")).collect::<Vec<_>>()
    };

    let plain = ["connect", "disconnect"].repeat(3);
    let mut multi = plain.clone();
    multi.insert(2, "coupler 1.1.0 frames Some(Ready) Some(Ready)");

    assert_eq!(told(true, true, false), multi);
    assert_eq!(told(true, false, false), multi);
    assert_eq!(told(false, true, false), plain);
    assert_eq!(told(true, true, true), plain);
}

/// Verify that target discovery configures the coupler for each scan format. A Fast
/// response identifies a device already in RF Multi mode. Searching for the coupler
/// itself requires no such conversion.
#[test]
fn the_way_to_an_rf_device_follows_the_search_for_it() {
    use zweidraehte_ets_files::schema::{RfCapabilities, RfReception, RfTransmission};

    let catalog = catalog("", "");
    let mut device = device(&catalog);
    device.topology.domain_address = Some(zweidraehte_project::DomainAddress::Rf([1, 2, 3, 4, 5, 6]));
    device.rf = RfCapabilities {
        receives: Some(RfReception::ReadyFast),
        sends: Some(RfTransmission::ReadyFastSlow),
        multi_program: true,
        coupler: false,
    };

    let mut media = path_coupler(RF_COUPLER, Medium::Tp1, Medium::Rf, true);
    media.features.rf_multi = true;

    let searched = |device: &Device| {
        let mut target = Fake::new(0x0012);
        target.rf_multi_couplers = true;

        let mut way = crate::access::RfWay::new(&[media.clone()], device, crate::access::Tool::default());
        block_on(way.before_search(&mut target)).expect("the way is told before the search");
        block_on(way.before_round(&mut target)).expect("the way is told before a round");
        way.answered();
        (target.calls, way.answered_in_multi())
    };

    let fast = "coupler 1.1.0 frames Some(Fast) Some(Fast)".to_string();

    assert_eq!(searched(&device), (vec![fast.clone(), fast], true));

    device.rf.coupler = true;

    assert_eq!(searched(&device), (Vec::<String>::new(), false));
}

/// Verify the single Ready-mode retry after the first direct connection to an RF
/// Multi target receives no response. A plain program, a later connection, or a
/// failed retry gets no further attempt.
#[test]
fn an_unanswered_rf_multi_program_is_tried_once_more() {
    let catalog = catalog("", "");
    let mut device = device(&catalog);
    device.topology.domain_address = Some(zweidraehte_project::DomainAddress::Rf([1, 2, 3, 4, 5, 6]));
    device.rf.multi_program = true;

    let connects = |device: &Device, unanswered: usize| {
        let mut target = Fake::new(0x0012);
        target.unanswered_connections = unanswered;

        let mut bounded = link_past(&mut target, &DIRECT, &catalog, device, crate::access::Tool::default());
        let first = block_on(bounded.connect(false, &Credential::Plain)).is_ok();
        drop(bounded);
        (first, target.calls.iter().filter(|call| *call == "connect").count())
    };

    assert_eq!(connects(&device, 1), (true, 2));
    assert_eq!(connects(&device, 2), (false, 2));

    let mut plain = device.clone();
    plain.rf.multi_program = false;

    assert_eq!(connects(&plain, 1), (false, 1));
}

/// An RF Multi device a tool found in RF Ready frames is still an RF Ready
/// device, which hears RF Ready frames only: the connection that sets its
/// RF Multi type goes out in them, as AN186 2.4.2 has it set "according
/// the initial state". One found in fast frames, or by no search of the
/// tool's own, is set in fast ones.
#[test]
fn an_rf_multi_type_is_set_in_the_frames_the_device_was_found_in() {
    use crate::access::{RfFrames, RfWay, Tool};
    use zweidraehte_ets_files::schema::{RfCapabilities, RfReception};

    let catalog = catalog("", "");
    let mut device = device(&catalog);
    device.rf = RfCapabilities { receives: Some(RfReception::ReadyFast), multi_program: true, ..Default::default() };
    device.topology.domain_address = Some(zweidraehte_project::DomainAddress::Rf([1, 2, 3, 4, 5, 6]));

    let tool = Tool { on_rf: true, domain: device.topology.domain_address, multi: true, ..Tool::default() };

    // The device answers the search after `rounds` rounds, `None` to
    // none of the tool's own.
    let set_in = |rounds: Option<usize>| {
        let mut target = Fake::new(0x0012);
        let mut way = RfWay::new(&[], &device, tool);

        if let Some(rounds) = rounds {
            for round in 1..=rounds {
                block_on(way.before_round(&mut target)).expect("the interface is told");

                if round < rounds {
                    way.unanswered();
                }
            }

            way.answered();
        }

        block_on(way.before_connection(&mut target, true, true, false, true)).expect("the interface is told")
    };

    // The first round asks fast, the second in RF Ready frames.
    assert_eq!(set_in(Some(1)), Some(RfFrames::Fast));
    assert_eq!(set_in(Some(2)), Some(RfFrames::Ready));
    assert_eq!(set_in(None), Some(RfFrames::Fast));
}

/// A tool that reaches the device by radio, and a device that is not on
/// RF, pass no media coupler.
#[test]
fn no_media_coupler_is_told_where_none_carries_the_frames() {
    let catalog = catalog("", "");
    let couplers = [path_coupler(RF_COUPLER, Medium::Tp1, Medium::Rf, true)];
    let path = CommunicationPath { couplers: couplers.to_vec() };
    let mut on_rf = device(&catalog);
    on_rf.topology.domain_address = Some(zweidraehte_project::DomainAddress::Rf([1, 2, 3, 4, 5, 6]));

    let by_radio =
        crate::access::Tool { on_rf: true, domain: on_rf.topology.domain_address, ..crate::access::Tool::default() };

    for (device, tool) in [(&on_rf, by_radio), (&device(&catalog), crate::access::Tool::default())] {
        let mut target = Fake::new(0x0012);
        let mut bounded = link_past(&mut target, &path, &catalog, device, tool);
        block_on(bounded.connect(false, &Credential::Plain)).expect("the device connects");

        assert_eq!(target.calls, ["credential plain", "connect"]);
    }
}

// ================================================================================
// A device that has the address already
// ================================================================================

/// Callbacks that let the device occupying the address be unloaded.
struct Unloading;

impl LoadCallbacks for Unloading {
    async fn access_key(&mut self, _level: u8) -> Option<u32> {
        None
    }

    async fn confirm_full_download(&mut self) -> bool {
        false
    }

    async fn confirm_replacement(&mut self, _previous: [u8; 6], _current: [u8; 6]) -> Replacement {
        Replacement::Declined
    }

    async fn confirm_unexpected_key(&mut self) -> bool {
        false
    }

    async fn unload_conflicting_device(&mut self, _address: IndividualAddress) -> bool {
        true
    }
}

/// The serial number of the device that occupies the address.
const OCCUPANT: [u8; 6] = [0, 0xFA, 0, 0, 0, 99];

/// Address the fixture device, on a mask with interface objects, where
/// another device may answer at its address. The one fake answers for
/// whichever device a connection reaches.
fn address_beside_an_occupant(
    network: &mut Network,
    target: &mut Fake,
    callbacks: &mut impl LoadCallbacks,
) -> LoadOutcome {
    let catalog = coupler_catalog(PROGRAMMING_MODE_RESOURCE);
    let configured = coupler_device(&catalog, false);
    let request = LoadRequest {
        device: &configured,
        master_data: &catalog,
        options: DownloadOptions::individual_address(),
        access_key: None,
        local: Domain::new(Medium::Tp1, None),
        path: &DIRECT,
        ip_routing: false,
        local_address: None,
    };
    block_on(load_device(target, network, request, DeviceProgrammingState::default(), callbacks))
}

#[test]
fn a_device_occupying_the_address_is_unloaded_by_its_serial_number_where_the_caller_says_so() {
    let occupied =
        || Network { programming: vec![FACTORY], serials: HashMap::from([(OCCUPANT, TARGET)]), ..Default::default() };
    let occupant = || {
        let mut target = Fake::new(COUPLER_MASK);
        target.memory.insert(0x60, 0x81);
        target.properties.insert((0, 11), OCCUPANT.to_vec());

        target
    };

    // Asked for its serial number over a plain connection, the occupant is
    // given the address of a device without one, and the address is checked
    // again before the configured device gets it.
    let (mut network, mut target) = (occupied(), occupant());
    address_beside_an_occupant(&mut network, &mut target, &mut Unloading).result.expect("the address loads");

    assert_eq!(network.calls[..5], [
        "present 1.1.23",
        "scan",
        "write 15.15.255 by serial",
        "present 1.1.23",
        "write 1.1.23"
    ]);
    assert_eq!(target.calls[..4], ["credential plain", "connect", "read Index(0) pid 11", "disconnect"]);

    // A caller that does not say so keeps the occupant where it is.
    let (mut network, mut target) = (occupied(), occupant());

    let outcome = address_beside_an_occupant(&mut network, &mut target, &mut NoCallbacks);

    assert_eq!(outcome.result, Err(LoadError::AddressOccupied { address: TARGET }));
    assert_eq!(target.calls, [] as [&str; 0]);
    assert!(!network.calls.iter().any(|call| call.starts_with("write")));
}

#[test]
fn an_occupant_that_cannot_be_readdressed_by_a_serial_number_keeps_the_address() {
    let occupied =
        || Network { programming: vec![FACTORY], serials: HashMap::from([(OCCUPANT, TARGET)]), ..Default::default() };
    let refused = |network: &mut Network, target: &mut Fake| {
        let outcome = address_beside_an_occupant(network, target, &mut Unloading);

        assert_eq!(outcome.result, Err(LoadError::AddressOccupied { address: TARGET }));
        assert!(!network.calls.iter().any(|call| call.starts_with("write")), "{:?}", network.calls);
    };

    // It reports no serial number.
    let (mut network, mut target) = (occupied(), Fake::new(COUPLER_MASK));
    refused(&mut network, &mut target);

    assert_eq!(target.calls, ["credential plain", "connect", "read Index(0) pid 11", "disconnect"]);

    // Its mask has no interface objects to read one from: it is not asked.
    let (mut network, mut target) = (occupied(), Fake::new(0x0012));
    refused(&mut network, &mut target);

    assert_eq!(target.calls, ["credential plain", "connect", "disconnect"]);

    // It reports a number that names no single device.
    let (mut network, mut target) = (occupied(), Fake::new(COUPLER_MASK));
    target.properties.insert((0, 11), vec![0; 6]);
    refused(&mut network, &mut target);

    // It still answers at the address after it was told to leave it.
    let mut network = Network { present: vec![TARGET], ..occupied() };
    let mut target = Fake::new(COUPLER_MASK);
    target.properties.insert((0, 11), OCCUPANT.to_vec());

    let outcome = address_beside_an_occupant(&mut network, &mut target, &mut Unloading);

    assert_eq!(outcome.result, Err(LoadError::AddressOccupied { address: TARGET }));
    assert!(!network.calls.contains(&"write 1.1.23".to_owned()));
}

/// The tool's own interface, as its local management describes it.
fn interface(
    address: IndividualAddress,
    programming_mode_readable: bool,
    connection: crate::access::LocalConnection,
) -> crate::access::LocalInterface {
    crate::access::LocalInterface {
        address,
        serial: Some([0x00, 0xFA, 0, 0, 0, 1]),
        programming_mode_readable,
        connection,
    }
}

#[test]
fn the_address_of_the_tools_own_interface_is_given_to_no_device() {
    use crate::access::LocalConnection::LinkLayer;

    // An interface that cannot say whether it is in programming mode
    // keeps its address: the load ends before anybody is asked to press a
    // button.
    let mut network = Network { programming: vec![FACTORY], ..Default::default() };
    let mut target = Fake::new(COUPLER_MASK);
    target.interface_address = Some(TARGET);

    let outcome = address_beside_an_occupant(&mut network, &mut target, &mut Unloading);
    assert_eq!(outcome.result, Err(LoadError::AddressOfInterface { address: TARGET }));
    assert!(!network.calls.iter().any(|call| call.starts_with("write") || call.contains("scan")));

    // One that can say it, and is not the device found, keeps it too.
    let mut network =
        Network { programming: vec![FACTORY], local: Some(interface(TARGET, true, LinkLayer)), ..Default::default() };
    let outcome =
        load_network(&mut network, &mut Fake::new(0x0012), DownloadOptions::INDIVIDUAL_ADDRESS, Default::default());

    assert_eq!(outcome.result, Err(LoadError::AddressOfInterface { address: TARGET }));
    assert_eq!(network.calls, ["present 1.1.23", "scan", "local programming mode?"]);
}

#[test]
fn an_interface_found_in_programming_mode_takes_its_address_locally() {
    use crate::access::LocalConnection::LinkLayer;

    // No device answers the scan; the interface says it is in programming
    // mode, and is given the address through its local management.
    let mut network =
        Network { local: Some(interface(FACTORY, true, LinkLayer)), local_programming: true, ..Default::default() };
    let outcome =
        load_network(&mut network, &mut Fake::new(0x0012), DownloadOptions::INDIVIDUAL_ADDRESS, Default::default());
    outcome.result.expect("the interface takes its address");

    assert_eq!(network.calls, ["present 1.1.23", "scan", "local programming mode?", "local address 1.1.23"]);
    assert!(outcome.state.individual_address_loaded);
    assert_eq!(outcome.state.serial_number, Some([0x00, 0xFA, 0, 0, 0, 1]));

    // Its application cannot follow over the bus behind it.
    let mut network =
        Network { local: Some(interface(FACTORY, true, LinkLayer)), local_programming: true, ..Default::default() };
    let options = DownloadOptions::INDIVIDUAL_ADDRESS | DownloadOptions::APPLICATION;

    let mut target = Fake::new(0x0012);
    let outcome = load_network(&mut network, &mut target, options, Default::default());

    assert_eq!(outcome.result, Err(LoadError::InterfaceApplicationNeedsLocalConnection));
    assert!(outcome.state.individual_address_loaded, "the address it took counts");
    assert!(target.calls.is_empty(), "nothing is sent to the interface over the bus");
}

#[test]
fn the_operator_puts_an_interface_without_a_button_into_programming_mode() {
    use crate::access::LocalConnection::LinkLayer;

    // The interface's programming mode is readable but never on by itself.
    // The operator has the tool switch it on; the scan then finds it, it
    // takes its address locally and leaves programming mode again.
    let mut network = Network { local: Some(interface(FACTORY, true, LinkLayer)), ..Default::default() };
    let mut callbacks = SwitchToSerial { scans: 0, asked: Vec::new(), then: ProgrammingModeWait::SwitchInterface };
    let outcome = load_network_with(
        &mut network,
        &mut Fake::new(0x0012),
        DownloadOptions::INDIVIDUAL_ADDRESS,
        Default::default(),
        &mut callbacks,
    );
    outcome.result.expect("the interface takes its address");

    assert_eq!(network.calls, [
        "present 1.1.23",
        "local programming mode on",
        "scan",
        "local programming mode?",
        "local programming mode off",
        "local address 1.1.23",
    ]);
    assert!(!network.local_programming);
    assert!(outcome.state.individual_address_loaded);

    // A wait that ends without the interface found takes it out of
    // programming mode too: here a device on the bus answers as well.
    let mut network =
        Network { local: Some(interface(FACTORY, true, LinkLayer)), programming: vec![FACTORY], ..Default::default() };
    let mut callbacks = SwitchToSerial { scans: 0, asked: Vec::new(), then: ProgrammingModeWait::SwitchInterface };
    let outcome = load_network_with(
        &mut network,
        &mut Fake::new(0x0012),
        DownloadOptions::INDIVIDUAL_ADDRESS,
        Default::default(),
        &mut callbacks,
    );

    assert_eq!(outcome.result, Err(LoadError::MultipleDevicesInProgrammingMode { addresses: vec![FACTORY, FACTORY] }));
    assert_eq!(network.calls.last().map(String::as_str), Some("local programming mode off"));
    assert!(!network.local_programming);

    // Through an interface whose programming mode the tool cannot read
    // there is nothing to switch.
    let mut network = Network::default();
    let mut callbacks = SwitchToSerial { scans: 0, asked: Vec::new(), then: ProgrammingModeWait::SwitchInterface };
    let outcome = load_network_with(
        &mut network,
        &mut Fake::new(0x0012),
        DownloadOptions::INDIVIDUAL_ADDRESS,
        Default::default(),
        &mut callbacks,
    );

    assert!(matches!(outcome.result, Err(LoadError::Unsupported(_))));
    assert!(!network.calls.iter().any(|call| call.starts_with("local programming mode")));
}

#[test]
fn a_connection_to_the_interface_as_a_device_loads_it_without_a_search() {
    use crate::access::LocalConnection::Local;

    // An interface that holds another address gets the device's.
    let mut network = Network { local: Some(interface(FACTORY, false, Local)), ..Default::default() };
    let outcome =
        load_network(&mut network, &mut Fake::new(0x0012), DownloadOptions::INDIVIDUAL_ADDRESS, Default::default());
    outcome.result.expect("the interface takes its address");

    assert_eq!(network.calls, ["local address 1.1.23"]);
    assert!(outcome.state.individual_address_loaded);
    assert_eq!(outcome.state.serial_number, Some([0x00, 0xFA, 0, 0, 0, 1]), "it is known by it from now on");

    // One that holds it already is written nothing.
    let mut network = Network { local: Some(interface(TARGET, false, Local)), ..Default::default() };
    let outcome =
        load_network(&mut network, &mut Fake::new(0x0012), DownloadOptions::INDIVIDUAL_ADDRESS, Default::default());
    outcome.result.expect("the address is there");

    assert!(network.calls.is_empty());
    assert!(outcome.state.individual_address_loaded);

    // One that refuses the write is reported, and the load goes on
    // without the address on record.
    let mut network =
        Network { local: Some(interface(FACTORY, false, Local)), local_refuses: true, ..Default::default() };
    let outcome =
        load_network(&mut network, &mut Fake::new(0x0012), DownloadOptions::INDIVIDUAL_ADDRESS, Default::default());
    outcome.result.expect("a refused local write ends no load");

    assert!(!outcome.state.individual_address_loaded);
    assert!(outcome.warnings.contains(&LoadWarning::LocalNetworkConfigurationRefused));
}

#[test]
fn a_device_with_a_known_serial_number_is_loaded_on_directly_where_the_tool_can() {
    let options = DownloadOptions::APPLICATION | DownloadOptions::INDIVIDUAL_ADDRESS;

    // The address session reads the device's serial number; the switch is
    // asked for it after the session's restart, before the application's
    // connection, whatever the tool answers.
    for direct in [false, true] {
        let mut network =
            Network { programming: vec![FACTORY], programming_serial: Some(SERIAL), ..Default::default() };
        let mut target = secure_target(false, Some(FDSK));
        target.direct = direct;

        let outcome = load_secure_with(options, &mut network, false, &mut target, Default::default(), &mut NoCallbacks);
        outcome.result.expect("the address and application load");

        let switched = target
            .calls
            .iter()
            .position(|call| call.starts_with("direct"))
            .unwrap_or_else(|| panic!("no switch in {:?}", target.calls));

        assert_eq!(target.calls[switched], format!("direct {SERIAL:02x?} plain"));
        assert!(
            target.calls[..switched].iter().any(|call| call.starts_with("restart") || call.starts_with("master reset")),
            "after the restart: {:?}",
            target.calls
        );
        assert_eq!(target.calls[switched + 2], "connect", "before the application's connection");
    }

    // A device whose serial number the session did not learn is not.
    let mut network = Network { programming: vec![FACTORY], ..Default::default() };
    let mut target = Fake::new(0x0012);
    target.memory.insert(0x60, 0x81);

    let outcome = load_network(&mut network, &mut target, options, DeviceProgrammingState::default());
    outcome.result.expect("the address and application load");

    assert!(!target.calls.iter().any(|call| call.starts_with("direct")));
}

// ================================================================================
// Reset
// ================================================================================

#[test]
fn a_reset_restarts_the_device_under_the_key_it_was_left_with() {
    let catalog = catalog("", "");

    // A device that cannot be secured, on a mask that confirms no restart,
    // gets the basic restart.
    let configured = device(&catalog);

    let mut target = Fake::new(0x0012);
    let request = ResetRequest::new(&configured, &catalog, &DIRECT);
    block_on(reset_device(&mut target, request, &DeviceProgrammingState::default()))
        .result
        .expect("the device restarts");

    assert_eq!(target.calls, ["credential plain", "connect", "restart", "disconnect"]);

    // A secure-capable device is restarted by a master reset that erases
    // nothing, secured under the tool key on record.
    let configured = secure_device(&catalog, true);

    let state = DeviceProgrammingState { loaded_key: LoadedKey::Key(TOOL_KEY.into()), ..Default::default() };
    let mut target = secure_target(true, Some(TOOL_KEY));

    let request = ResetRequest::new(&configured, &catalog, &DIRECT);
    block_on(reset_device(&mut target, request, &state)).result.expect("the device restarts");

    let key = format!("credential key {:02x}", TOOL_KEY[0]);
    assert_eq!(target.calls, [key.as_str(), "connect", "synchronize", "master reset 1", "disconnect"]);

    // A key the device does not hold ends the reset with its connection
    // closed and nothing sent.
    let mut target = secure_target(true, Some(FDSK));
    let outcome = block_on(reset_device(&mut target, request, &state)).result;
    assert!(matches!(outcome, Err(LoadError::Access(_))), "{outcome:?}");
    assert!(!target.open);
    assert!(!target.calls.iter().any(|call| call.contains("reset") || call == "restart"));
}

#[test]
fn a_secured_reset_needs_a_way_that_carries_the_restarts_answer() {
    let catalog = catalog("", "");
    let configured = secure_device(&catalog, true);

    let state = DeviceProgrammingState { loaded_key: LoadedKey::Key(TOOL_KEY.into()), ..Default::default() };
    let request = ResetRequest::new(&configured, &catalog, &DIRECT);

    // The answer of a confirmed restart is five octets, and the envelope
    // of a secured frame thirteen.
    let mut target = secure_target(true, Some(TOOL_KEY));
    target.interface_apdu = 17;

    assert_eq!(
        block_on(reset_device(&mut target, request, &state)).result,
        Err(LoadError::InsufficientApduLength {
            available: 17,
            required: 18,
            restricted_by: ApduRestriction::Interface
        })
    );
    assert_eq!(target.calls, [] as [&str; 0]);

    let mut target = secure_target(true, Some(TOOL_KEY));
    target.interface_apdu = 18;
    block_on(reset_device(&mut target, request, &state)).result.expect("the device restarts");

    // A plain restart fits a standard frame.
    let plain = device(&catalog);

    let mut target = Fake::new(0x0012);
    target.interface_apdu = 15;
    block_on(reset_device(&mut target, ResetRequest::new(&plain, &catalog, &DIRECT), &Default::default()))
        .result
        .expect("the device restarts");
}

/// A task that records nothing else of the device still says what the
/// couplers on its way reported, so that the next task need not ask them.
#[test]
fn a_task_that_only_asks_reports_the_couplers_on_its_way_too() {
    let catalog = catalog("", ROUTING_LENGTH_RESOURCE);
    let configured = device(&catalog);

    let path = CommunicationPath { couplers: vec![path_coupler(LINE_COUPLER, Medium::Tp1, Medium::Tp1, true)] };
    let behind_a_coupler = || {
        let mut target = Fake::new(0x0012).with_coupler(LINE_COUPLER, &[(58, &[0, 100])]);
        target.max_apdu = 200;

        target
    };

    let state = DeviceProgrammingState::default();
    let reported = [(LINE_COUPLER, 100)];

    let reset =
        block_on(reset_device(&mut behind_a_coupler(), ResetRequest::new(&configured, &catalog, &path), &state));
    reset.result.expect("the device restarts");

    assert_eq!(reset.coupler_lengths, reported);

    let asked = block_on(device_info(&mut behind_a_coupler(), InfoRequest::new(&configured, &catalog, &path), &state));
    assert_eq!(asked.coupler_lengths, reported);

    let compared =
        block_on(compare_device(&mut behind_a_coupler(), CompareRequest::new(&configured, &catalog, &path), &state));

    assert_eq!(compared.coupler_lengths, reported);
}

// ================================================================================
// Compare
// ================================================================================

fn compared(catalog: &Arc<MasterData>, product_options: &str, target: &mut Fake) -> Comparison {
    compare_configured(&device_with(catalog, product_options), catalog, target)
}

fn compare_configured(configured: &Device, catalog: &Arc<MasterData>, target: &mut Fake) -> Comparison {
    let request = CompareRequest::new(configured, catalog, &DIRECT);
    block_on(compare_device(target, request, &DeviceProgrammingState::default())).result.expect("the device answers")
}

/// The fixture device with a one-octet parameter over each of the
/// application's octets at 101h..103h, holding what the segment holds
/// there (2, 3, 4). The octet at 100h is the program's own data.
fn parameterized(catalog: &Arc<MasterData>, product_options: &str) -> Device {
    let mut configured = device_with(catalog, product_options);

    for (number, address) in (0x101..=0x103u32).enumerate() {
        configured.applications[0].parameters.push(crate::provider::Parameter {
            id: format!("M-00FA_A-0001-01-0000_P-{}", number + 1),
            location: crate::ResourceLocation::standard_memory(address),
            bit_offset: 0,
            size_bits: 8,
            value: Some(vec![(address - 0xFF) as u8]),
            byte_ordered: false,
            raw_capacity: None,
            customer_adjustable: false,
        });
    }

    configured
}

#[test]
fn a_device_that_does_not_answer_is_found_to_differ_in_its_address() {
    let catalog = catalog("", "");
    let mut target = Fake::new(0x0012);
    target.absent = true;

    let found = compared(&catalog, "", &mut target);

    // The installation differs from the project in this device; nothing
    // of what it would hold was looked at.
    assert!(!found.is_equal());
    assert_eq!(found.differences, [Difference::DeviceNotFound]);
    assert_eq!(found.individual_address_loaded, Some(false));
    assert_eq!(found.medium_config_loaded, Some(false));
    assert_eq!(found.application_program_loaded, None);
    assert_eq!(found.parameters_loaded, None);
    assert_eq!(found.communication_part_loaded, None);
    assert_eq!(target.calls, ["credential plain", "connect"]);

    // A device that answers has its address, whatever else it holds.
    let found = compared(&catalog, "", &mut Fake::new(0x0012));
    assert_eq!(found.individual_address_loaded, Some(true));
    assert_eq!(found.medium_config_loaded, Some(true));
}

/// A device whose application slot is in `state` and holds `program`,
/// with the four octets of the fixture application behind it.
fn loaded_with(state: u8, program: [u8; 5]) -> Fake {
    let mut target = holding(state, program);

    for (offset, octet) in [1, 2, 3, 4].into_iter().enumerate() {
        target.memory.insert(0x100 + offset as u32, octet);
    }

    target
}

/// The three flags of a comparison: application program, parameters,
/// group communication.
fn flags(found: &Comparison) -> [Option<bool>; 3] {
    [found.application_program_loaded, found.parameters_loaded, found.communication_part_loaded]
}

#[test]
fn a_comparison_first_asks_which_program_the_device_holds() {
    let catalog = catalog("", PARTIAL_RESOURCES);

    // The configured program, loaded. Nothing was written, and the
    // connection is closed again.
    let mut target = loaded_with(1, PROGRAM);
    let found = compared(&catalog, "", &mut target);
    assert!(found.is_equal(), "{:?}", found.differences);
    assert_eq!(found.application_program_loaded, Some(true));
    assert!(!target.open);
    assert!(!target.calls.iter().any(|call| call.starts_with("write")));

    // An unloaded slot identifies nothing, so its identifier (at 104h) is
    // not asked for, and nothing that belongs to a program is loaded.
    let mut target = loaded_with(0, PROGRAM);
    let found = compared(&catalog, "", &mut target);
    assert_eq!(found.differences, [Difference::ApplicationNotLoaded { second: false }]);
    assert_eq!(flags(&found), [Some(false); 3]);
    assert!(!target.calls.iter().any(|call| call.starts_with("read 0x104")), "{:?}", target.calls);

    // Another version of the program is another program.
    let other = [0x00, 0xFA, 0x00, 0x01, 0x02];
    let mut target = loaded_with(1, other);
    let found = compared(&catalog, "", &mut target);
    assert_eq!(found.differences, [Difference::OtherApplication {
        second: false,
        configured: PROGRAM,
        reported: other.to_vec()
    }]);
    assert_eq!(flags(&found), [Some(false); 3]);
    assert_eq!(
        found.differences[0].to_string(),
        "another application program is loaded (project 00FA000101, device 00FA000102)"
    );
}

#[test]
fn a_mask_that_identifies_no_program_has_its_program_taken_as_loaded() {
    let catalog = catalog("", "");

    // Nothing tells of a program at 104h or 10Bh here, and neither is read.
    let mut target = loaded_with(0, [0; 5]);
    let found = compared(&catalog, "", &mut target);

    assert!(found.is_equal(), "{:?}", found.differences);
    assert_eq!(found.application_program_loaded, Some(true));
    assert!(!target.calls.iter().any(|call| call.starts_with("read 0x104") || call.starts_with("read 0x10b")));
}

#[test]
fn a_device_of_the_configured_program_is_compared_by_what_the_project_configures() {
    let catalog = catalog("", PARTIAL_RESOURCES);
    let configured = parameterized(&catalog, "");

    let mut target = loaded_with(1, PROGRAM);
    let found = compare_configured(&configured, &catalog, &mut target);
    assert_eq!(found.parameters_loaded, Some(true));
    assert!(target.calls.contains(&"read 0x101 3".to_owned()), "{:?}", target.calls);

    // The program's own data is not the project's: a device that changed
    // it, as a running device changes its run state, is not different.
    target.memory.insert(0x100, 0x77);

    let found = compare_configured(&configured, &catalog, &mut target);
    assert!(found.is_equal(), "{:?}", found.differences);

    // A parameter's octet changed on the device is.
    target.memory.insert(0x102, 0x30);

    let found = compare_configured(&configured, &catalog, &mut target);
    assert_eq!(found.differences, [Difference::Contents(vec![crate::interp::OctetDifference {
        location: crate::ResourceLocation::standard_memory(0x102),
        configured: 3,
        device: 0x30
    }])]);
    assert_eq!(flags(&found), [Some(true), Some(false), None]);
    assert!(found.differences[0].to_string().starts_with("1 octet(s) differ; "), "{}", found.differences[0]);

    // The contents of another program are not asked for.
    let mut target = loaded_with(0, PROGRAM);
    compare_configured(&configured, &catalog, &mut target);

    assert!(!target.calls.contains(&"read 0x101 3".to_owned()), "{:?}", target.calls);
}

#[test]
fn a_comparison_returns_what_the_device_holds() {
    let catalog = catalog("", PARTIAL_RESOURCES);
    let configured = parameterized(&catalog, "");

    let mut target = loaded_with(1, PROGRAM);
    target.memory.insert(0x102, 0x30);
    let found = compare_configured(&configured, &catalog, &mut target);
    let contents = found.contents.expect("the program is the configured one");

    let at = crate::ResourceLocation::standard_memory;
    assert_eq!([0x101, 0x102, 0x103].map(|address| contents.image.byte_at(at(address))), [2, 0x30, 4]);
    // The program's own octet was not asked for.
    assert_eq!([0x100, 0x101].map(|address| contents.image.mask_at(at(address))), [0, 0xFF]);

    let values: Vec<_> = contents.parameters.iter().map(|parameter| parameter.value.clone()).collect();
    assert_eq!(values, [[2], [0x30], [4]]);

    // Another program's memory says nothing about this one.
    let found = compare_configured(&configured, &catalog, &mut loaded_with(0, PROGRAM));
    assert_eq!(found.contents, None);
}

fn compare_further(
    task: CompareFurther,
    configured: &Device,
    catalog: &Arc<MasterData>,
    target: &mut Fake,
    state: DeviceProgrammingState,
) -> Comparison {
    let request = CompareRequest::new(configured, catalog, &DIRECT);

    block_on(DeviceLink::new(target, request).perform(task, state)).result.expect("the device answers")
}

#[test]
fn the_programs_own_memory_is_compared_only_when_asked_for_and_is_no_difference() {
    let catalog = catalog("", PARTIAL_RESOURCES);
    let configured = parameterized(&catalog, "");
    let mut target = loaded_with(1, PROGRAM);
    target.memory.insert(0x100, 0x77);

    let compare = |task, target: &mut Fake| {
        compare_further(task, &configured, &catalog, target, DeviceProgrammingState::default())
    };
    let found = compare(CompareFurther::default(), &mut target);
    assert!(found.is_equal(), "{:?}", found.differences);
    assert_eq!(found.program_memory, None);

    target.calls.clear();
    let found = compare(CompareFurther::default().with_program_memory(true), &mut target);
    assert!(found.is_equal(), "{:?}", found.differences);
    let own = crate::ResourceLocation::standard_memory(0x100);
    assert_eq!(
        found.program_memory,
        Some(vec![crate::interp::OctetDifference { location: own, configured: 1, device: 0x77 }])
    );
    assert_eq!(found.contents.expect("the program is the configured one").image.byte_at(own), 0x77);
    // The parameters are not read a second time.
    assert!(target.calls.contains(&"read 0x100 1".to_owned()), "{:?}", target.calls);
    assert_eq!(target.calls.iter().filter(|call| *call == "read 0x101 3").count(), 1, "{:?}", target.calls);
}

#[test]
fn the_senders_of_secured_telegrams_are_compared_without_their_sequence_numbers() {
    // Only a mask with group communication has security tables.
    const ASSOCIATIONS: &str = r#"<Resource Name="GroupAssociationTable" Access="remote">
      <Location AddressSpace="Property" InterfaceObjectRef="2" PropertyID="23" StartAddress="0"/>
      <ResourceType Length="2" Flavour="AssociationTable_SystemB"/>
      <AccessRights Read="Runtime" Write="Configuration"/></Resource>"#;

    let xml = MASTER_DATA
        .replace("{features}", "")
        .replace("{resources}", &format!("{PARTIAL_RESOURCES}{ASSOCIATIONS}"))
        .replace(r#"ManagementModel="Bcu1""#, r#"ManagementModel="SystemB""#);
    let catalog: Arc<MasterData> = Arc::new(xml.parse().expect("fixture Master Data parses"));
    let mut configured = secure_device_with(&catalog, true, r#" MaxSecurityIndividualAddressEntries="8""#);
    let peers = [(1, 40), (2, 50)].map(|(number, sequence)| (IndividualAddress::new(1, 1, number), sequence));
    configured.keys =
        configured.keys.clone().with_application_security(SecurityConfig::new(Vec::new(), peers.to_vec(), Vec::new()));

    let state = || DeviceProgrammingState { loaded_key: LoadedKey::Key(TOOL_KEY.into()), ..Default::default() };
    let holding_peers = |rows: &[[u8; 8]]| {
        let mut target = loaded_with(1, PROGRAM);
        target.max_apdu = 55;
        target.device_key = Some(TOOL_KEY);
        target.properties.insert((0, 1), vec![0, 0]);
        target.properties.insert((1, 1), vec![0, 17]);
        target.properties.insert((2, 1), vec![0, 2]);
        target.arrays.insert((2, 23), (2, Vec::new()));
        target.arrays.insert((1, 53), (18, Vec::new()));
        target.arrays.insert((1, 61), (1, Vec::new()));
        target.arrays.insert((1, 54), (8, rows.concat()));

        target
    };

    // The plain comparison goes by the octets, and keeps to it: it is what
    // others are measured against.
    let counted = [[0x11, 1, 0, 0, 0, 0, 1, 0], [0x11, 2, 0, 0, 0, 0, 2, 0]];
    let request = CompareRequest::new(&configured, &catalog, &DIRECT);
    let found = block_on(compare_device(&mut holding_peers(&counted), request, &state())).result;
    assert!(!found.expect("the device answers").is_equal());

    let mut target = holding_peers(&counted);
    let found = compare_further(CompareFurther::default(), &configured, &catalog, &mut target, state());
    assert!(found.is_equal(), "{:?}", found.differences);
    let contents = found.contents.expect("the program is the configured one");
    let table = contents.tables.iter().find(|table| table.kind == crate::build::TableKind::SecurityPeers);
    assert_eq!(table.expect("the table was read").rows.len(), 2);

    // More rows than the project has are found, and fewer are not a failure.
    for (rows, missing, surplus) in [
        (&[[0x11, 1, 0, 0, 0, 0, 1, 0], [0x11, 2, 0, 0, 0, 0, 2, 0], [0x11, 3, 0, 0, 0, 0, 0, 1]][..], None, Some(3)),
        (&[[0x11, 1, 0, 0, 0, 0, 1, 0]][..], Some(2), None),
    ] {
        let mut target = holding_peers(rows);
        let found = compare_further(CompareFurther::default(), &configured, &catalog, &mut target, state());
        let address = |number: Option<u8>| number.map(|number| IndividualAddress::new(1, 1, number));
        assert_eq!(found.differences, [Difference::SecurityPeers {
            missing: address(missing).into_iter().collect(),
            surplus: address(surplus).into_iter().collect(),
        }]);
        assert_eq!(found.communication_part_loaded, Some(false));
    }
}

#[test]
fn the_ip_side_is_compared_by_its_settings() {
    let catalog = ip_catalog(PARTIAL_RESOURCES);
    let configured = ip_secure_device(&catalog, ResolvedKeyMaterial::default());
    let mut target = loaded_with(1, PROGRAM);
    target.descriptor = 0x5012;
    target.properties.insert((0, 1), vec![0, 0]);
    target.properties.insert((1, 1), vec![0, 11]);
    target.properties.insert((1, 66), vec![224, 0, 23, 12]);
    target.properties.insert((1, 67), vec![32]);
    target.properties.insert((1, 55), vec![4]);

    let found = compare_further(
        CompareFurther::default(),
        &configured,
        &catalog,
        &mut target,
        DeviceProgrammingState::default(),
    );

    // What the device does not have says nothing, and the service families are
    // set over a secured connection only.
    assert_eq!(found.differences, [Difference::IpSetting {
        setting: IpSetting::TimeToLive,
        configured: vec![16],
        device: vec![32],
    }]);
    assert_eq!(found.differences[0].to_string(), "the multicast time to live differs (project \"16\", device \"32\")");
    assert_eq!(found.medium_config_loaded, Some(false));
    assert_eq!(found.parameters_loaded, Some(true));
}

#[test]
fn what_a_product_says_its_device_changes_by_itself_is_not_compared() {
    // The third octet of the application's segment is the device's own.
    const EXCLUDED: &str = r#"<DeviceCompare>
        <ExcludeMemory CodeSegment="M-00FA_A-0001-01-0000_AS-100" Offset="2" Size="1" />
      </DeviceCompare>"#;

    let catalog = catalog("", PARTIAL_RESOURCES);

    let mut target = loaded_with(1, PROGRAM);
    target.memory.insert(0x102, 0x30);

    let found = compare_configured(&parameterized(&catalog, EXCLUDED), &catalog, &mut target);
    assert!(found.is_equal(), "{:?}", found.differences);
    assert_eq!(found.parameters_loaded, Some(true));

    // The octets beside it are compared as ever.
    target.memory.insert(0x103, 0x40);

    let found = compare_configured(&parameterized(&catalog, EXCLUDED), &catalog, &mut target);
    assert_eq!(found.differences, [Difference::Contents(vec![crate::interp::OctetDifference {
        location: crate::ResourceLocation::standard_memory(0x103),
        configured: 4,
        device: 0x40
    }])]);

    // What the device's user may have set on the device is the user's:
    // the second octet is a parameter of that kind here, and whatever the
    // device holds there is not a difference. The load itself writes the
    // project's value as ever.
    let mut configured = parameterized(&catalog, "");
    configured.applications[0].parameters[0].value = Some(vec![9]);
    configured.applications[0].parameters[0].customer_adjustable = true;

    let mut adjusted = loaded_with(1, PROGRAM);
    adjusted.memory.insert(0x101, 0x55);

    assert!(compare_configured(&configured, &catalog, &mut adjusted).is_equal());

    configured.applications[0].parameters[0].customer_adjustable = false;

    let found = compare_configured(&configured, &catalog, &mut adjusted);
    assert_eq!(found.differences, [Difference::Contents(vec![crate::interp::OctetDifference {
        location: crate::ResourceLocation::standard_memory(0x101),
        configured: 9,
        device: 0x55
    }])]);

    // Published programs name the segment by the id it had before the
    // program was registered: the segment is the one with that id behind
    // the program's.
    let unregistered = EXCLUDED.replace("M-00FA_A-0001-01-0000_AS-100", "M-00FA_A-0001-01-FFFF_AS-100");
    let mut target = loaded_with(1, PROGRAM);
    target.memory.insert(0x102, 0x30);

    assert!(compare_configured(&parameterized(&catalog, &unregistered), &catalog, &mut target).is_equal());

    // An exclusion that names a segment the program does not have
    // excludes nothing, and the product stays what it was otherwise.
    let nowhere = EXCLUDED.replace("_AS-100", "_AS-200");
    let found = compare_configured(&parameterized(&catalog, &nowhere), &catalog, &mut target);
    assert_eq!(found.parameters_loaded, Some(false));
}

#[test]
fn a_compatible_manufacturers_program_passes_where_the_product_allows_it() {
    const GROUPS: &str = r#"<Manufacturers>
      <Manufacturer Id="M-00FA" Name="Program" KnxManufacturerId="250" CompatibilityGroup="250"/>
      <Manufacturer Id="M-00FB" Name="Sibling" KnxManufacturerId="251" CompatibilityGroup="250"/>
      <Manufacturer Id="M-00FC" Name="Stranger" KnxManufacturerId="252"/>
    </Manufacturers><MaskVersions>"#;
    const ALLOWED: &str = r#"<Options DeviceCompareAllowCompatibleManufacturerId="true" />"#;

    let xml = MASTER_DATA
        .replace("<MaskVersions>", GROUPS)
        .replace("{features}", "")
        .replace("{resources}", PARTIAL_RESOURCES);
    let catalog: Arc<MasterData> = Arc::new(xml.parse().expect("fixture Master Data parses"));
    let sibling = [0x00, 0xFB, 0x00, 0x01, 0x01];
    let stranger = [0x00, 0xFC, 0x00, 0x01, 0x01];

    assert!(compared(&catalog, ALLOWED, &mut loaded_with(1, sibling)).is_equal());
    assert!(!compared(&catalog, ALLOWED, &mut loaded_with(1, stranger)).is_equal());

    // Without the product's word the manufacturer has to be its own.
    assert!(!compared(&catalog, "", &mut loaded_with(1, sibling)).is_equal());
}

#[test]
fn a_reported_identifier_of_four_octets_has_a_manufacturer_of_one() {
    let catalog = catalog("", "");
    let configured = device(&catalog);
    let program = &configured.applications[0];
    let same = |reported: &[u8]| compare::same_program(reported, program, false, &catalog);

    assert!(same(&PROGRAM));
    assert!(same(&PROGRAM[1..]));

    // Number or version differ.
    assert!(!same(&[0xFA, 0x00, 0x02, 0x01]));
    assert!(!same(&[0xFA, 0x00, 0x01, 0x02]));

    // Neither of the two lengths names a program.
    assert!(!same(&PROGRAM[..3]));
    assert!(!same(&[]));
}

/// The group tables of a BCU 1: the address table at a fixed place, the
/// other two where a pointer octet of the device says.
const TABLE_RESOURCES: &str = r#"
<Resource Name="GroupAddressTable" Access="remote"><Location AddressSpace="StandardMemory" StartAddress="278"/>
  <ResourceType Length="0" Flavour="AddressTable_Bcu1"/><AccessRights Read="Runtime" Write="None"/></Resource>
<Resource Name="GroupAssociationTable" Access="remote">
  <Location AddressSpace="Pointer" PtrResource="GroupAssociationTablePtr"/>
  <ResourceType Length="0" Flavour="AssociationTable_Bcu1"/><AccessRights Read="Runtime" Write="None"/></Resource>
<Resource Name="GroupAssociationTablePtr" Access="remote"><Location AddressSpace="StandardMemory" StartAddress="273"/>
  <ResourceType Length="1" Flavour="Ptr_StandardMemory100"/><AccessRights Read="Runtime" Write="None"/></Resource>
<Resource Name="GroupObjectTable" Access="remote">
  <Location AddressSpace="Pointer" PtrResource="GroupObjectTablePtr"/>
  <ResourceType Length="0" Flavour="GroupObjectTable_Bcu11"/><AccessRights Read="Runtime" Write="None"/></Resource>
<Resource Name="GroupObjectTablePtr" Access="remote"><Location AddressSpace="StandardMemory" StartAddress="274"/>
  <ResourceType Length="1" Flavour="Ptr_StandardMemory100"/><AccessRights Read="Runtime" Write="None"/></Resource>"#;

#[test]
fn the_tables_of_an_image_are_found_where_its_own_pointers_say() {
    use crate::build::decode::{DecodedObject, Source};
    use crate::build::device_profile;
    use crate::{Image, ImageRange, ResourceLocation, Segment};

    let catalog = catalog("", TABLE_RESOURCES);
    let configured = device(&catalog);
    let profile = device_profile(&catalog, "MV-0012", &configured).expect("the fixture mask has a profile");
    let decode = |image: &Image| {
        Source {
            image,
            procedure: None,
            device: Some(&configured),
            profile: &profile,
            style: None,
            association_entry_size: None,
        }
        .decode()
    };

    // The page a device keeps its tables in. The pointers at 0111h and
    // 0112h name 0130h and 0140h.
    let mut page = vec![0u8; 0x100];
    page[0x11] = 0x30;
    page[0x12] = 0x40;

    // Three addresses: the device's own, then 1/0/1 and 1/0/2.
    page[0x16..0x1D].copy_from_slice(&[3, 0x11, 0x17, 0x08, 0x01, 0x08, 0x02]);

    // Object 0 sends on the second address and listens on the first.
    page[0x30..0x35].copy_from_slice(&[2, 2, 0, 1, 0]);

    // One object of one octet: a pointer to the flags in RAM, then its
    // value pointer, flags and type.
    page[0x40..0x45].copy_from_slice(&[1, 0x60, 0x50, 0x5F, 0x07]);

    let mut image = Image::new();
    image.merge(Segment::unmasked(ResourceLocation::standard_memory(0x100), page));

    let found = decode(&image);
    assert_eq!(found.addresses, [0x0801, 0x0802]);
    assert_eq!(found.objects, [DecodedObject { flags: 0x5F, size: Some(8) }]);
    assert_eq!(found.addresses_of(0), [0x0802, 0x0801]);

    // Each table as long as it says it is, and the two pointers.
    let at = |address, size| ImageRange::new(ResourceLocation::standard_memory(address), size);
    assert_eq!(found.ranges, [at(0x116, 7), at(0x130, 5), at(0x111, 1), at(0x140, 5), at(0x112, 1)]);

    // An image that holds the page as undefined holds no table: neither
    // a pointer nor a count of it says anything.
    let mut image = Image::new();
    image.merge(Segment::canvas(ResourceLocation::standard_memory(0x100), 0x100));

    let found = decode(&image);
    assert!(found.addresses.is_empty() && found.associations.is_empty() && found.objects.is_empty());

    // The address table is at a fixed place, and empty.
    assert_eq!(found.ranges, [at(0x116, 1)]);
}

/// How the fixture coupler routes group telegrams: one octet at 011Ch for
/// both of its lines.
const ROUTING_RESOURCE: &str = r#"<Resource Name="LcGrpConfig" Access="remote">
  <Location AddressSpace="StandardMemory" StartAddress="284"/>
  <ResourceType Length="1" Flavour="Lc_10"/><AccessRights Read="Runtime" Write="Configuration"/></Resource>"#;

#[test]
fn a_couplers_filter_table_is_read_and_compared_where_the_coupler_filters_by_it() {
    use crate::provider::GroupFilterConfiguration;
    use zweidraehte_project::CouplerRoutingPolicy;
    use zweidraehte_proto::address::GroupAddress;

    // A line coupler that passes 0/0/9 and 0/0/17 on.
    let catalog = coupler_catalog(&format!("{FILTER_TABLE_RESOURCE}{ROUTING_RESOURCE}"));
    let product = ProductData::from_mtxml_str(&as_coupler(PRODUCT).replace("{options}", "").replace("{secure}", ""))
        .expect("fixture product parses")
        .bind_master_data(Arc::clone(&catalog))
        .expect("fixture document binds");

    let mut installation = InstallationConfiguration::new(IndividualAddress::new(1, 1, 0));
    let mut filter = GroupFilterConfiguration::new(CouplerRoutingPolicy::Filter);
    filter.addresses.extend([GroupAddress([0, 9]), GroupAddress([0, 17])]);
    installation.topology.group_filter = Some(filter);

    let configured =
        Device::new(&product, installation, &EncodedConfiguration::default(), ResolvedKeyMaterial::default())
            .expect("fixture device normalizes");
    let compare = |target: &mut Fake| {
        let request = CompareRequest::new(&configured, &catalog, &DIRECT);
        block_on(compare_device(target, request, &DeviceProgrammingState::default()))
            .result
            .expect("the device answers")
    };
    let table_reads = |target: &Fake| target.calls.iter().filter(|call| call.starts_with("read 0x200 ")).count();

    // A coupler with the four octets of the fixture application, routing
    // as the octet at 011Ch says, with the two addresses in its table.
    let coupler = |routing: u8| {
        let mut target = Fake::new(COUPLER_MASK);
        target.memory.extend([(0x100, 1), (0x101, 2), (0x102, 3), (0x103, 4)]);
        target.memory.extend([(0x11C, routing), (0x201, 0x02), (0x202, 0x02)]);

        target
    };

    // The device filters both directions by its table. How it routes is
    // asked before the table is read.
    let mut target = coupler(0x33);
    let found = compare(&mut target);
    assert!(found.is_equal(), "{:?}", found.differences);
    assert_eq!(found.communication_part_loaded, Some(true));

    // What it holds comes back with the addresses spelled out.
    let tables = found.contents.expect("the program is the configured one").tables;
    let passed: Vec<_> = tables.iter().flat_map(|table| &table.rows).map(|row| row.content).collect();
    assert_eq!(passed, [[0, 9], [0, 17]].map(|address| crate::build::RowContent::GroupAddress(GroupAddress(address))));

    let asked = target.calls.iter().position(|call| call == "read 0x11c 1").expect("the routing is asked for");

    let read = target.calls.iter().position(|call| call.starts_with("read 0x200 ")).expect("the table is read");
    assert!(asked < read, "{:?}", target.calls);

    // The device passes 0/0/24 on as well: one bit more.
    target.memory.insert(0x203, 0x01);

    let found = compare(&mut target);
    assert_eq!(found.differences, [Difference::FilterTable { differing_bits: 1 }]);
    assert_eq!(found.communication_part_loaded, Some(false));
    assert_eq!(found.differences[0].to_string(), "the filter table differs in 1 bit(s)");

    // A device that routes neither direction by its table is not asked
    // for the table. What the project has it pass on, it does not hold.
    let mut target = coupler(0x12);
    let found = compare(&mut target);

    assert_eq!(table_reads(&target), 0, "{:?}", target.calls);
    assert_eq!(found.differences, [Difference::FilterTable { differing_bits: 2 }]);
}

/// Location of the fixture coupler's group-filter enable setting.
const FILTER_TABLE_USE_RESOURCE: &str = r#"<Resource Name="GroupFilterTableUse" Access="remote">
  <Location AddressSpace="Property" InterfaceObjectRef="6" Occurrence="1" PropertyID="67" StartAddress="0"/>
  <ResourceType Length="1"/><AccessRights Read="Runtime" Write="Configuration"/></Resource>"#;

#[test]
fn no_filter_table_is_built_for_a_coupler_whose_parameter_switches_the_table_off() {
    use crate::provider::{GroupFilterConfiguration, Parameter};
    use zweidraehte_project::CouplerRoutingPolicy;
    use zweidraehte_proto::address::GroupAddress;

    let catalog = coupler_catalog(&format!("{FILTER_TABLE_RESOURCE}{FILTER_TABLE_USE_RESOURCE}"));
    let product = ProductData::from_mtxml_str(&as_coupler(PRODUCT).replace("{options}", "").replace("{secure}", ""))
        .expect("fixture product parses")
        .bind_master_data(Arc::clone(&catalog))
        .expect("fixture document binds");

    let mut installation = InstallationConfiguration::new(IndividualAddress::new(1, 1, 0));
    let mut filter = GroupFilterConfiguration::new(CouplerRoutingPolicy::Filter);
    filter.addresses.insert(GroupAddress([0, 9]));
    installation.topology.group_filter = Some(filter);

    let configured =
        Device::new(&product, installation, &EncodedConfiguration::default(), ResolvedKeyMaterial::default())
            .expect("fixture device normalizes");

    // Whether the image of a full download holds the table at 200h, for
    // the device with a parameter of `value` at `location`.
    let table_built = |location: crate::ResourceLocation, value: Option<Vec<u8>>| {
        let mut configured = configured.clone();
        configured.applications[0].parameters.push(Parameter {
            id: "M-00FA_A-0001-01-0000_P-1".into(),
            location,
            bit_offset: 0,
            size_bits: 8,
            value,
            byte_ordered: false,
            raw_capacity: None,
            customer_adjustable: false,
        });

        let profile =
            crate::build::device_profile(&catalog, "MV-0920", &configured).expect("the fixture mask resolves");
        let built = crate::build(&BuildInput {
            device: &configured,
            profile: &profile,
            options: DownloadOptions::APPLICATION,
            access: DeviceAccess::Remote,
            online: &OnlineFacts::default(),
        })
        .expect("the fixture builds");

        let table = crate::ImageRange::new(crate::ResourceLocation::standard_memory(0x200), 64);
        built.image.expect("a full download builds an image").find_covering(&table).is_some()
    };

    let switch = crate::ResourceLocation::property(6, 1, 67, 0);

    // The parameter at the place the mask names decides, by being zero.
    assert!(!table_built(switch, Some(vec![0])));
    assert!(table_built(switch, Some(vec![1])));

    // A parameter without a value says nothing, and neither does one
    // somewhere else.
    assert!(table_built(switch, None));
    assert!(table_built(crate::ResourceLocation::property(6, 1, 66, 0), Some(vec![0])));
}

// ================================================================================
// Device info
// ================================================================================

/// The bus voltage as the analogue input it is measured at.
const VOLTAGE_RESOURCE: &str = r#"<Resource Name="DeviceBusVoltage" Access="remote">
  <Location AddressSpace="ADC" StartAddress="1"/>
  <ResourceType Length="2" Flavour="Voltage_Adc"/><AccessRights Read="Runtime" Write="None"/></Resource>"#;

fn asked(catalog: &Arc<MasterData>, configured: &Device, target: &mut Fake) -> DeviceInfo {
    let request = InfoRequest::new(configured, catalog, &DIRECT);
    block_on(device_info(target, request, &DeviceProgrammingState::default())).result.expect("the device answers")
}

/// The resources an info holds, by section.
fn resources(info: &DeviceInfo, section: InfoSection) -> Vec<(ResourceName, &[u8])> {
    info.items
        .iter()
        .filter(|item| item.section == section)
        .filter_map(|item| match &item.value {
            InfoValue::Resource { name, octets, .. } => Some((*name, octets.as_slice())),
            _ => None,
        })
        .collect()
}

#[test]
fn a_device_is_asked_for_what_its_mask_names_section_by_section() {
    let catalog = catalog("", &[PARTIAL_RESOURCES, SERIAL_RESOURCE, VOLTAGE_RESOURCE].concat());
    let configured = device(&catalog);
    let mut target = holding(1, PROGRAM);
    target.properties.insert((0, 11), vec![0, 0xFA, 1, 2, 3, 4]);

    let info = asked(&catalog, &configured, &mut target);
    assert_eq!(info.mask_version, 0x0012);
    assert_eq!(info.individual_address, IndividualAddress::new(1, 1, 23));

    // The address is the one the device was reached at, which no mask
    // has to name a place for. The voltage is the sum the input gave.
    assert_eq!(resources(&info, InfoSection::General), [
        (ResourceName::IndividualAddress, &[0x11, 23][..]),
        (ResourceName::DeviceSerialNumber, &[0, 0xFA, 1, 2, 3, 4][..]),
        (ResourceName::DeviceBusVoltage, &ADC_SUM.to_be_bytes()[..]),
    ]);
    assert_eq!(resources(&info, InfoSection::Application), [
        (ResourceName::ApplicationId, &PROGRAM[..]),
        (ResourceName::ApplicationLoadStatus, &[1][..])
    ]);
    assert_eq!(info.resource(ResourceName::ApplicationLoadStatus), Some(&[1][..]));

    // Nothing the mask has no place for, and no coupler's kind of a
    // device that is none.
    assert_eq!(info.items.len(), 5, "{:?}", info.items);

    // Nothing was written, and the connection is closed again.
    assert!(!target.open);
    assert!(!target.calls.iter().any(|call| call.starts_with("write")), "{:?}", target.calls);

    // The device itself comes before its application program.
    let position = |call: &str| target.calls.iter().position(|made| made == call).expect(call);
    assert!(position("adc 1 8") < position("read 0x104 5"), "{:?}", target.calls);
}

#[test]
fn an_item_a_device_does_not_give_is_left_out() {
    let catalog = catalog("", &[PARTIAL_RESOURCES, SERIAL_RESOURCE].concat());
    let configured = device(&catalog);

    // The device has no serial number to give.
    let mut target = holding(1, PROGRAM);

    let info = asked(&catalog, &configured, &mut target);

    assert_eq!(info.resource(ResourceName::DeviceSerialNumber), None);
    assert_eq!(info.resource(ResourceName::ApplicationId), Some(&PROGRAM[..]));
}

#[test]
fn a_product_made_to_be_secured_is_asked_for_the_state_of_its_security() {
    let catalog = coupler_catalog(PARTIAL_RESOURCES);
    let states_of = |secure: bool, max_apdu: u16, program: [u8; 5]| {
        let configured = coupler_device(&catalog, secure);
        let mut target = Fake::new(COUPLER_MASK);
        target.max_apdu = max_apdu;
        target.security_on = true;

        for (offset, octet) in program.into_iter().enumerate() {
            target.memory.insert(260 + offset as u32, octet);
        }

        target.properties.insert((0, 1), vec![0, 0]);
        target.properties.insert((1, 1), vec![0, 17]);

        let info = asked(&catalog, &configured, &mut target);
        let states = info
            .items
            .into_iter()
            .filter(|item| item.section == InfoSection::Security)
            .map(|item| item.value)
            .collect::<Vec<_>>();
        (states, target.calls)
    };
    let states = |secure, max_apdu| states_of(secure, max_apdu, PROGRAM);

    // The fake knows one state, and it by its object's type alone: the
    // other two it refuses, and they are left out.
    let (found, _) = states(true, 200);

    assert_eq!(found, [InfoValue::FunctionState {
        object_type: 17,
        occurrence: 0,
        property: 51,
        input: vec![0, 0],
        octets: vec![0, 1],
    }]);

    // A frame too short for the type names the object by its index.
    let (found, calls) = states(true, 15);

    assert_eq!(found, []);
    assert!(!calls.iter().any(|call| call == "mode?"), "{calls:?}");

    // Another product is not asked, whatever objects the device has.
    let (found, calls) = states(false, 200);

    assert_eq!(found, []);
    assert!(!calls.iter().any(|call| call == "mode?"), "{calls:?}");

    // Neither is a device that says it holds another program: it is not
    // the device the product describes.
    let (found, calls) = states_of(true, 200, [0x00, 0xFA, 0x00, 0x02, 0x01]);

    assert_eq!(found, []);
    assert!(!calls.iter().any(|call| call == "mode?"), "{calls:?}");
}

#[test]
fn a_search_for_an_object_ends_behind_index_254_on_a_device_that_answers_at_every_index() {
    let catalog = coupler_catalog("");
    let configured = coupler_device(&catalog, false);

    let mut target = Fake::new(COUPLER_MASK);

    // Every index holds an object of no known type, also those no device
    // has.
    for index in 0..=300 {
        target.properties.insert((index, 1), vec![0xFF, 0xFF]);
    }

    let info = asked(&catalog, &configured, &mut target);

    // None of the objects a section belongs to was found.
    assert!(info.items.iter().all(|item| item.section != InfoSection::Ip), "{:?}", info.items);
    assert!(target.calls.iter().any(|call| call == "read Index(254) pid 1"));
    assert!(!target.calls.iter().any(|call| call == "read Index(255) pid 1"));
}

#[test]
fn a_coupler_says_its_kind_by_its_address_or_is_asked_for_it() {
    // A coupler that `declares` a kind has a router object to say it in.
    let asked_at = |mask: &str, descriptor: u16, address: IndividualAddress, declares: Option<u8>| {
        let xml = MASTER_DATA
            .replace("MV-0012", mask)
            .replace(r#"MaskVersion="18""#, &format!(r#"MaskVersion="{descriptor}""#))
            .replace("{features}", "")
            .replace("{resources}", "");
        let catalog: Arc<MasterData> = Arc::new(xml.parse().expect("fixture Master Data parses"));

        let product = ProductData::from_mtxml_str(
            &PRODUCT.replace("MV-0012", mask).replace("{options}", "").replace("{secure}", ""),
        )
        .expect("fixture product parses")
        .bind_master_data(Arc::clone(&catalog))
        .expect("fixture document binds");
        let configured = Device::new(
            &product,
            InstallationConfiguration::new(address),
            &EncodedConfiguration::default(),
            ResolvedKeyMaterial::default(),
        )
        .expect("fixture device normalizes");
        let mut target = Fake::new(descriptor);

        if let Some(declared) = declares {
            target.properties.insert((0, 1), vec![0, 0]);
            target.properties.insert((1, 1), vec![0, 6]);
            target.properties.insert((1, 59), vec![declared]);
        }

        let info = asked(&catalog, &configured, &mut target);
        let kind = info.items.iter().find_map(|item| match item.value {
            InfoValue::Coupler(kind) => Some(kind),
            _ => None,
        });
        (kind, target.calls)
    };
    let kind = |mask, descriptor, address| asked_at(mask, descriptor, address, None).0;

    // A coupler address says what the coupler couples.
    assert_eq!(kind("MV-0910", 0x0910, IndividualAddress::new(1, 1, 0)), Some(CouplerKind::Line));
    assert_eq!(kind("MV-0910", 0x0910, IndividualAddress::new(1, 0, 0)), Some(CouplerKind::Backbone));

    // A device that is no coupler has no kind.
    assert_eq!(kind("MV-0012", 0x0012, IndividualAddress::new(1, 1, 0)), None);

    // At a device address the coupler is asked.
    let device_address = IndividualAddress::new(1, 1, 23);
    let (kind, _) = asked_at("MV-0920", COUPLER_MASK, device_address, Some(2));

    assert_eq!(kind, Some(CouplerKind::Declared(2)));

    // Also one whose mask knows no objects, which has no kind to give.
    let (kind, calls) = asked_at("MV-0910", 0x0910, device_address, None);

    assert_eq!(kind, None);
    assert!(calls.iter().any(|call| call == "read Index(0) pid 1"), "{calls:?}");
}

// ================================================================================
// Read
// ================================================================================

#[test]
fn a_device_is_read_for_what_its_user_may_have_set_where_its_product_asks_for_that() {
    use crate::provider::Parameter;

    const SYNC: &str = r#"<Options CustomerAdjustableParameters="Sync" />"#;

    let catalog = catalog("", "");
    let parameter = |id: &str, start: u32, bit_offset: u8, size_bits: u16, customer_adjustable: bool| Parameter {
        id: id.into(),
        location: crate::ResourceLocation::standard_memory(start),
        bit_offset,
        size_bits,
        value: Some(vec![0]),
        byte_ordered: false,
        raw_capacity: None,
        customer_adjustable,
    };

    // The second and third octet of the segment are the user's: one whole,
    // the other in its low nibble. The first is the project's alone.
    let configured = |options: &str| {
        let mut configured = device_with(&catalog, options);
        configured.applications[0].parameters.extend([
            parameter("fixed", 0x100, 0, 8, false),
            parameter("level", 0x102, 4, 4, true),
            parameter("mode", 0x101, 0, 8, true),
        ]);

        configured
    };
    let read = |configured: &Device| {
        let mut target = loaded_with(1, PROGRAM);
        target.memory.extend([(0x101, 0x5A), (0x102, 0xC7)]);

        let request = ReadRequest::new(configured, &catalog, &DIRECT);
        let found = block_on(read_device(&mut target, request, &DeviceProgrammingState::default())).result;
        (found.expect("the device answers"), target.calls)
    };

    // Both in one read, by place; nothing is written, and the connection
    // is closed again.
    let (found, calls) = read(&configured(SYNC));

    let values: Vec<(&str, &[u8])> =
        found.iter().map(|parameter| (parameter.id.as_str(), parameter.value.as_slice())).collect();

    assert_eq!(values, [("mode", &[0x5A][..]), ("level", &[0x07][..])]);
    assert_eq!(calls, ["credential plain", "connect", "read 0x101 2", "disconnect"]);

    // A product that does not ask to be read is sent nothing, whatever it
    // marks, and neither is one that marks nothing.
    for options in ["", r#"<Options CustomerAdjustableParameters="Write" />"#] {
        let (found, calls) = read(&configured(options));
        assert!(found.is_empty() && calls.is_empty(), "{options}: {calls:?}");
    }

    let (found, calls) = read(&device_with(&catalog, SYNC));

    assert!(found.is_empty() && calls.is_empty(), "{calls:?}");
}

// ================================================================================
// Products nothing is loaded into
// ================================================================================

/// The fixture device with `options` in its program, on hardware that has
/// an individual address or none.
fn device_on_hardware(catalog: &Arc<MasterData>, options: &str, has_individual_address: bool) -> Device {
    let product = ProductData::from_mtxml_str(&PRODUCT.replace("{options}", options).replace("{secure}", ""))
        .expect("fixture product parses")
        .bind_master_data(Arc::clone(catalog))
        .expect("fixture document binds")
        .bind_hardware_individual_address(has_individual_address);

    Device::new(
        &product,
        InstallationConfiguration::new(IndividualAddress::new(1, 1, 23)),
        &EncodedConfiguration::default(),
        ResolvedKeyMaterial::default(),
    )
    .expect("fixture device normalizes")
}

fn load_configured(catalog: &Arc<MasterData>, configured: &Device, options: DownloadOptions) -> (LoadOutcome, Fake) {
    let mut target = Fake::new(0x0012);
    let request = LoadRequest {
        device: configured,
        master_data: catalog,
        options,
        access_key: None,
        local: Domain::new(Medium::Tp1, None),
        path: &DIRECT,
        ip_routing: false,
        local_address: None,
    };
    let state = DeviceProgrammingState::default();
    let outcome = block_on(load_device(&mut target, &mut NoNetwork, request, state, &mut NoCallbacks));
    (outcome, target)
}

#[test]
fn hardware_without_an_individual_address_is_sent_nothing_by_any_task() {
    let catalog = catalog("", "");
    let passive = device_on_hardware(&catalog, "", false);
    let refused = || LoadError::Build(crate::BuildError::Unprogrammable(crate::Unprogrammable::NoIndividualAddress));

    let state = DeviceProgrammingState::default();

    // The address alone is refused as the application is: there is no
    // device to give it to.
    for options in [DownloadOptions::APPLICATION, DownloadOptions::individual_address()] {
        let (outcome, target) = load_configured(&catalog, &passive, options);

        assert_eq!(outcome.result, Err(refused()), "{options}");
        assert_eq!(outcome.state, state, "{options}");
        assert!(target.calls.is_empty(), "{:?}", target.calls);
    }

    let mut target = Fake::new(0x0012);
    let request = UnloadRequest {
        device: &passive,
        master_data: &catalog,
        options: DownloadOptions::APPLICATION,
        access_key: None,
        path: &DIRECT,
        local: None,
    };
    let unloaded = block_on(unload_device(&mut target, &mut NoNetwork, request, loaded(), &mut NoCallbacks));
    assert_eq!(unloaded.result, Err(refused()));
    assert_eq!(unloaded.state, loaded());

    let reset = block_on(reset_device(&mut target, ResetRequest::new(&passive, &catalog, &DIRECT), &state)).result;
    assert_eq!(reset, Err(refused()));

    let compared =
        block_on(compare_device(&mut target, CompareRequest::new(&passive, &catalog, &DIRECT), &state)).result;

    assert_eq!(compared.err(), Some(refused()));

    let asked = block_on(device_info(&mut target, InfoRequest::new(&passive, &catalog, &DIRECT), &state)).result;
    assert_eq!(asked.err(), Some(refused()));
    assert!(target.calls.is_empty(), "{:?}", target.calls);

    // Hardware with an address is loaded as ever.
    let (outcome, target) =
        load_configured(&catalog, &device_on_hardware(&catalog, "", true), DownloadOptions::APPLICATION);
    outcome.result.expect("the download completes");

    assert!(!target.calls.is_empty());
}

#[test]
fn a_product_marked_as_not_loadable_is_sent_nothing_and_recorded_as_loaded() {
    let catalog = catalog("", "");
    let message = r#"<Messages><Message Id="M-00FA_A-0001-01-0000_MSG-1" Name="NotLoadable" Text="Use the vendor's tool." /></Messages>"#;

    // A product that wants its load skipped silently: the load passes.
    let silent = device_with(&catalog, r#"<Options NotLoadable="SkipSilently" />"#);

    for options in [DownloadOptions::APPLICATION, DownloadOptions::individual_address()] {
        let (outcome, target) = load_configured(&catalog, &silent, options);

        assert_eq!(outcome.result, Ok(()), "{options}");

        // Nothing is left pending for the device, whatever was asked for.
        assert_eq!(outcome.state, loaded(), "{options}");
        assert!(target.calls.is_empty(), "{:?}", target.calls);
    }

    // One that wants it said fails the load, in its own words where it has
    // some, and is recorded as loaded all the same.
    let named = format!(
        r#"{message}<Options NotLoadable="DisplayError" NotLoadableMessageRef="M-00FA_A-0001-01-0000_MSG-1" />"#
    );

    for (options, expected) in
        [(named.as_str(), Some("Use the vendor's tool.")), (r#"<Options NotLoadable="DisplayError" />"#, None)]
    {
        let (outcome, target) =
            load_configured(&catalog, &device_with(&catalog, options), DownloadOptions::APPLICATION);

        assert_eq!(outcome.result, Err(LoadError::NotLoadable { message: expected.map(str::to_owned) }));
        assert_eq!(outcome.state, loaded());
        assert!(target.calls.is_empty(), "{:?}", target.calls);
    }

    let unnamed = LoadError::NotLoadable { message: None };

    assert_eq!(unnamed.to_string(), "the product is not loaded over the bus");
}

#[test]
fn a_failed_control_shows_the_message_its_program_has_for_it() {
    let catalog = catalog("", "");

    let run = |handler: &str| {
        let program = format!(
            r#"<LoadProcedures><LoadProcedure>
              <LdCtrlConnect />
              <LdCtrlCompareMem AddressSpace="Standard" Address="260" Size="1" InlineData="25">{handler}</LdCtrlCompareMem>
              <LdCtrlDisconnect />
            </LoadProcedure></LoadProcedures>
            <Messages><Message Id="M-00FA_A-0001-01-0000_M-1" Name="Variant" Text="Check the device selection!" /></Messages>"#
        );
        let xml = PRODUCT
            .replace("DefaultProcedure", "ProductProcedure")
            .replace("{options}", &program)
            .replace("{secure}", "");
        let product = ProductData::from_mtxml_str(&xml)
            .expect("fixture product parses")
            .bind_master_data(Arc::clone(&catalog))
            .expect("fixture document binds");
        let device = Device::new(
            &product,
            InstallationConfiguration::new(IndividualAddress::new(1, 1, 23)),
            &EncodedConfiguration::default(),
            ResolvedKeyMaterial::default(),
        )
        .expect("fixture device normalizes");

        match load_configured(&catalog, &device, DownloadOptions::APPLICATION).0.result {
            Err(LoadError::Execution(error)) => error.message,
            other => panic!("the comparison fails: {other:?}"),
        }
    };

    let found = "memory at 0104h: expected 25, the device holds 00";

    assert_eq!(
        run(r#"<OnError Cause="CompareMismatch" MessageRef="M-00FA_A-0001-01-0000_M-1" />"#),
        format!("Check the device selection! ({found})"),
    );

    // Without a message for this cause, or with one the program lacks, only
    // what was found is said.
    for handler in [
        "",
        r#"<OnError Cause="ResourceNotFound" MessageRef="M-00FA_A-0001-01-0000_M-1" />"#,
        r#"<OnError Cause="CompareMismatch" MessageRef="M-00FA_A-0001-01-0000_M-9" />"#,
    ] {
        assert_eq!(run(handler), found, "{handler}");
    }
}

/// Answers the question about an absent device with `load`, and then has
/// its serial number used rather than waiting for the button.
struct AbsentDevice {
    load: AddressLoad,
    asked: Vec<(IndividualAddress, Option<IndividualAddress>)>,
    /// Number of times the load consulted the programming-button wait callback.
    button_waits: usize,
}

impl LoadCallbacks for AbsentDevice {
    async fn access_key(&mut self, _level: u8) -> Option<u32> {
        None
    }

    async fn confirm_full_download(&mut self) -> bool {
        false
    }

    async fn confirm_replacement(&mut self, _previous: [u8; 6], _current: [u8; 6]) -> Replacement {
        Replacement::Declined
    }

    async fn confirm_unexpected_key(&mut self) -> bool {
        false
    }

    async fn awaiting_programming_mode(
        &mut self,
        _address: IndividualAddress,
        _waited: Duration,
    ) -> ProgrammingModeWait {
        self.button_waits += 1;
        ProgrammingModeWait::UseSerialNumber
    }

    async fn unload_conflicting_device(&mut self, _address: IndividualAddress) -> bool {
        false
    }

    async fn load_address(&mut self, address: IndividualAddress, answers_at: Option<IndividualAddress>) -> AddressLoad {
        self.asked.push((address, answers_at));

        // Whoever tries again gives up when that did not help.
        if self.load == AddressLoad::Retry && self.asked.len() > 1 { AddressLoad::Declined } else { self.load }
    }
}

/// A device reset to its factory state is no longer at its address. A load
/// that meets it there finds nothing, looks for its serial number, and
/// asks whether to load the address; going on loads it, here by the
/// serial number, and then the application.
#[test]
fn a_device_gone_from_its_address_is_offered_its_address() {
    let address = IndividualAddress::new(1, 1, 23);
    let state = DeviceProgrammingState { serial_number: Some(SERIAL), ..Default::default() };

    let mut network = Network { serials: HashMap::from([(SERIAL, FACTORY)]), ..Default::default() };
    let mut target = Fake::new(0x0012);
    target.unanswered_connections = 1;

    let mut declined = AbsentDevice { load: AddressLoad::Declined, asked: Vec::new(), button_waits: 0 };
    let outcome =
        load_network_with(&mut network, &mut target, DownloadOptions::APPLICATION, state.clone(), &mut declined);

    assert_eq!(declined.asked, [(address, Some(FACTORY))]);
    assert!(
        matches!(outcome.result, Err(LoadError::NotAtAddress { address: at, answers_at: Some(FACTORY) }) if at == address),
        "{:?}",
        outcome.result
    );

    let mut network = Network { serials: HashMap::from([(SERIAL, FACTORY)]), ..Default::default() };
    let mut target = Fake::new(0x0012);
    target.unanswered_connections = 1;

    let mut accepted = AbsentDevice { load: AddressLoad::ProgrammingButton, asked: Vec::new(), button_waits: 0 };
    let outcome =
        load_network_with(&mut network, &mut target, DownloadOptions::APPLICATION, state.clone(), &mut accepted);
    outcome.result.expect("the address and then the application load");

    assert_eq!(accepted.asked, [(address, Some(FACTORY))]);

    // The button was waited for, and the caller switched to the serial.
    assert!(accepted.button_waits > 0);
    assert!(network.calls.contains(&format!("write {address} by serial")), "{:?}", network.calls);

    // Chosen at the question, the serial number is used without the button.
    let mut network = Network { serials: HashMap::from([(SERIAL, FACTORY)]), ..Default::default() };
    let mut target = Fake::new(0x0012);
    target.unanswered_connections = 1;

    let mut by_serial = AbsentDevice { load: AddressLoad::SerialNumber, asked: Vec::new(), button_waits: 0 };
    let outcome = load_network_with(&mut network, &mut target, DownloadOptions::APPLICATION, state, &mut by_serial);
    outcome.result.expect("the address by serial number and then the application load");

    assert_eq!(by_serial.button_waits, 0, "nobody is asked to press the button");
    assert!(network.calls.contains(&format!("write {address} by serial")), "{:?}", network.calls);
}

/// A device that was disconnected is loaded once it is back, and keeps its
/// address: trying again is the load that was asked for, and no other.
#[test]
fn a_load_is_tried_again_without_writing_the_address() {
    let address = IndividualAddress::new(1, 1, 23);
    let retry = || AbsentDevice { load: AddressLoad::Retry, asked: Vec::new(), button_waits: 0 };

    let mut network = Network::default();
    let mut target = Fake::new(0x0012);
    target.unanswered_connections = 1;
    let mut once = retry();
    let state = DeviceProgrammingState::default();
    let outcome = load_network_with(&mut network, &mut target, DownloadOptions::APPLICATION, state.clone(), &mut once);
    outcome.result.expect("the device is back");
    assert_eq!(once.asked, [(address, None)]);
    assert!(!network.calls.iter().any(|call| call.starts_with("write")), "{:?}", network.calls);

    // One that stays away is asked about again.
    let mut target = Fake::new(0x0012);
    target.unanswered_connections = 2;
    let mut twice = retry();
    let outcome = load_network_with(&mut network, &mut target, DownloadOptions::APPLICATION, state, &mut twice);
    assert!(matches!(outcome.result, Err(LoadError::NotAtAddress { .. })), "{:?}", outcome.result);
    assert_eq!(twice.asked.len(), 2);
}

// ================================================================================
// What a build has where
// ================================================================================

/// The tables of a BCU 1, which keeps them one behind the other and says
/// where the second and the third are.
#[test]
fn the_tables_of_a_build_are_found_with_what_their_rows_mean() {
    use crate::build::{RowContent, TableKind, placed_tables};
    use zweidraehte_proto::address::GroupAddress;

    let mut data = vec![0; 0x40];
    data[0x11..0x13].copy_from_slice(&[0x1D, 0x22]);
    data[0x16..0x1D].copy_from_slice(&[3, 0x11, 0x17, 0x08, 0x01, 0x08, 0x02]);
    data[0x1D..0x22].copy_from_slice(&[2, 2, 0, 1, 1]);
    data[0x22..0x2A].copy_from_slice(&[2, 0xD0, 0x40, 0x5F, 0x00, 0x41, 0x4F, 0x07]);

    let catalog = catalog("", TABLE_RESOURCES);
    let device = device(&catalog);
    let profile = crate::build::device_profile(&catalog, "MV-0012", &device).expect("the fixture mask resolves");
    let input = BuildInput {
        device: &device,
        profile: &profile,
        options: DownloadOptions::APPLICATION,
        access: DeviceAccess::Remote,
        online: &OnlineFacts::default(),
    };

    let mut image = crate::Image::new();
    image
        .add(crate::Segment::unmasked(crate::ResourceLocation::standard_memory(0x100), data))
        .expect("one segment cannot overlap");
    let build = crate::Build { image: Some(image), procedure: None, required_apdu_length: 15 };

    let tables = placed_tables(&input, &build);
    let places: Vec<_> = tables
        .iter()
        .map(|table| {
            let pointers: Vec<_> = table.pointers.iter().map(|pointer| pointer.location.start()).collect();

            (table.kind, table.range.location.start(), table.range.size, pointers)
        })
        .collect();
    assert_eq!(places, [
        (TableKind::GroupAddresses, 0x116, 7, vec![]),
        (TableKind::Associations, 0x11D, 5, vec![0x111]),
        (TableKind::GroupObjects, 0x122, 8, vec![0x112]),
    ]);

    let rows = |index: usize| -> Vec<_> { tables[index].rows.iter().map(|row| (row.offset, row.content)).collect() };
    assert_eq!(rows(0), [
        (1, RowContent::OwnAddress(IndividualAddress::new(1, 1, 23))),
        (3, RowContent::GroupAddress(GroupAddress([8, 1]))),
        (5, RowContent::GroupAddress(GroupAddress([8, 2]))),
    ]);
    assert_eq!(rows(1), [
        (1, RowContent::Association { connection: 2, object: 0, sending: true, unused: false }),
        (3, RowContent::Association { connection: 1, object: 1, sending: true, unused: false }),
    ]);
    assert!(matches!(rows(2)[..], [
        (2, RowContent::Object { number: 0, size: Some(1), .. }),
        (5, RowContent::Object { number: 1, size: Some(8), .. }),
    ]));
}

/// A write says what it sends only where the octets come from the image.
#[test]
fn a_control_is_shown_with_the_octets_it_takes_from_the_image() {
    use crate::build::transfers;

    let built = |write: &str| {
        let xml = MASTER_DATA
            .replace("{features}", "")
            .replace("{resources}", "")
            .replace(r#"<LdCtrlWriteMem Address="256" Size="4" Verify="false" />"#, write);
        let catalog: Arc<MasterData> = Arc::new(xml.parse().expect("fixture Master Data parses"));
        let device = device(&catalog);
        let profile = crate::build::device_profile(&catalog, "MV-0012", &device).expect("the fixture mask resolves");
        let build = crate::build(&BuildInput {
            device: &device,
            profile: &profile,
            options: DownloadOptions::APPLICATION,
            access: DeviceAccess::Remote,
            online: &OnlineFacts::default(),
        })
        .expect("the fixture builds");
        let transfers = transfers(&build, &profile);
        assert_eq!(transfers.len(), build.procedure.expect("the fixture has a procedure").controls().len());

        let ranges = transfers.into_iter().flatten().map(|range| (range.location.start(), range.size));
        ranges.collect::<Vec<_>>()
    };

    assert_eq!(built(r#"<LdCtrlWriteMem Address="256" Size="4" Verify="false" />"#), [(256, 4)]);
    assert_eq!(built(r#"<LdCtrlWriteMem Address="257" Size="2" Verify="false" />"#), [(257, 2)]);
    assert_eq!(built(r#"<LdCtrlWriteMem Address="256" Size="2" Verify="false" InlineData="0102" />"#), []);
}
