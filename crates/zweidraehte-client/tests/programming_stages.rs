//! The download stages on a complete product and target fixture: the
//! provider normalizes the configured device, the builder makes its image
//! and procedure from the mask's document, and the interpreter executes the
//! procedure against device management.
//!
//! Execution runs against a recording device here; the client's bus
//! implementation of the same services, [`BusDeviceManagement`], is
//! exercised against an in-memory bus in the crate's own tests and against
//! hardware in `live_tunnel`.

use std::sync::Arc;

use zweidraehte_client::{BusDeviceManagement, IndividualAddress};
use zweidraehte_download::access::{
    AccessError, AccessErrorKind, AccessResult, ConnectionFacts, DeviceManagement, MemorySpace, ObjectSelector,
    PropertyDescription,
};
use zweidraehte_download::interp::{ExecutionErrorKind, ExecutionOptions, PropertyTypes};
use zweidraehte_download::provider::{Device, EncodedConfiguration, InstallationConfiguration, ResolvedKeyMaterial};
use zweidraehte_download::{Build, BuildInput, DownloadOptions, OnlineFacts};
use zweidraehte_ets_files::MasterData;
use zweidraehte_ets_files::product::ProductData;

/// A BCU 1 mask whose download procedure writes the application segment.
/// `{verify}` is the write control's `Verify` attribute.
const MASTER_DATA: &str = r#"
<KNX xmlns="http://knx.org/xml/project/23">
  <MasterData Id="MD-STAGES" Version="1"><MaskVersions>
    <MaskVersion Id="MV-0012" MaskVersion="18" Name="Stage fixture" ManagementModel="Bcu1" MediumTypeRefId="MT-0">
      <HawkConfigurationData><Procedures>
        <Procedure ProcedureType="Load" ProcedureSubType="all" Access="remote">
          <LdCtrlConnect />
          <LdCtrlWriteMem Address="256" Size="4" Verify="{verify}" />
          <LdCtrlDisconnect />
        </Procedure>
      </Procedures></HawkConfigurationData>
    </MaskVersion>
  </MaskVersions></MasterData>
</KNX>"#;

/// An application with one four-byte EEPROM segment at 100h holding
/// 01 02 03 04.
const PRODUCT: &str = r#"
<KNX xmlns="http://knx.org/xml/project/23" CreatedBy="stage-test" ToolVersion="1">
  <ManufacturerData><Manufacturer RefId="M-00FA"><ApplicationPrograms>
    <ApplicationProgram Id="M-00FA_A-0001-01-0000" ApplicationNumber="1" ApplicationVersion="1"
      ProgramType="ApplicationProgram" MaskVersion="MV-0012" Name="Stage fixture"
      LoadProcedureStyle="DefaultProcedure" PeiType="0" DefaultLanguage="en-US"
      DynamicTableManagement="false" Linkable="false">
      <Static><Code>
        <AbsoluteSegment Id="M-00FA_A-0001-01-0000_AS-100" Address="256" Size="4" MemoryType="EEPROM">
          <Data>AQIDBA==</Data>
        </AbsoluteSegment>
      </Code></Static>
    </ApplicationProgram>
  </ApplicationPrograms></Manufacturer></ManufacturerData>
</KNX>"#;

const ADDRESS: IndividualAddress = IndividualAddress::new(1, 1, 23);

/// The fixture's catalog, with the write control verifying or not.
fn catalog(verify: bool) -> Arc<MasterData> {
    let xml = MASTER_DATA.replace("{verify}", if verify { "true" } else { "false" });
    Arc::new(xml.parse().expect("synthetic catalog parses"))
}

/// The provider's normalized device at 1.1.23, bound to `catalog`.
fn device(catalog: &Arc<MasterData>) -> Device {
    let product = ProductData::from_mtxml_str(PRODUCT)
        .expect("synthetic product parses")
        .bind_master_data(Arc::clone(catalog))
        .expect("fixture document binds");

    Device::new(
        &product,
        InstallationConfiguration::new(ADDRESS),
        &EncodedConfiguration::default(),
        ResolvedKeyMaterial::default(),
    )
    .expect("fixture device normalizes")
}

/// Build the full application download offline.
fn build(catalog: &MasterData, device: &Device) -> (zweidraehte_download::DeviceProfile, Build) {
    let profile = zweidraehte_download::build::device_profile(catalog, "MV-0012", device).expect("profile resolves");
    let build = zweidraehte_download::build(&BuildInput {
        device,
        profile: &profile,
        options: DownloadOptions::APPLICATION,
        access: zweidraehte_download::profile::DeviceAccess::Remote,
        online: &OnlineFacts::default(),
    })
    .expect("fixture builds");
    (profile, build)
}

/// Simulated device with erased memory. Record service calls and optionally refuse
/// memory writes.
#[derive(Default)]
struct Recording {
    calls: Vec<String>,
    refuse_writes: bool,
    open: bool,
}

impl DeviceManagement for Recording {
    async fn connect(
        &mut self,
        _connectionless: bool,
        _credential: &zweidraehte_download::access::Credential,
    ) -> AccessResult<ConnectionFacts> {
        self.calls.push("connect".into());
        self.open = true;

        Ok(ConnectionFacts { descriptor: 0x0012, max_apdu: 15 })
    }

    async fn disconnect(&mut self) -> AccessResult<()> {
        self.calls.push("disconnect".into());
        self.open = false;

        Ok(())
    }

    fn is_connected(&self) -> bool {
        self.open
    }

    async fn synchronize(&mut self) -> AccessResult<()> {
        self.calls.push("synchronize".into());
        Ok(())
    }

    async fn read_memory(
        &mut self,
        _space: MemorySpace,
        address: u32,
        count: u32,
        _extended: bool,
    ) -> AccessResult<Vec<u8>> {
        self.calls.push(format!("read {address:#x} {count}"));
        Ok(vec![0; count as usize])
    }

    async fn write_memory(
        &mut self,
        _space: MemorySpace,
        address: u32,
        data: &[u8],
        verify: bool,
        _extended: bool,
    ) -> AccessResult<()> {
        let bytes: String = data.iter().map(|byte| format!("{byte:02x}")).collect();
        self.calls.push(format!("write {address:#x} {bytes} verify={verify}"));

        if self.refuse_writes {
            return Err(AccessError::new(AccessErrorKind::WriteProtected, "read-only memory"));
        }

        Ok(())
    }

    async fn read_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        _start: u16,
        _count: u16,
        _element_size: u16,
    ) -> AccessResult<Vec<u8>> {
        Err(AccessError::new(AccessErrorKind::ResourceUnavailable, format!("no property {pid} on {object:?}")))
    }

    async fn write_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        _start: u16,
        _count: u16,
        _data: &[u8],
        _verify: bool,
    ) -> AccessResult<()> {
        Err(AccessError::new(AccessErrorKind::ResourceUnavailable, format!("no property {pid} on {object:?}")))
    }

    async fn describe_property(&mut self, object: ObjectSelector, pid: u16) -> AccessResult<PropertyDescription> {
        Err(AccessError::new(AccessErrorKind::ResourceUnavailable, format!("no property {pid} on {object:?}")))
    }

    async fn control_property(&mut self, object: ObjectSelector, pid: u16, _data: &[u8]) -> AccessResult<u8> {
        Err(AccessError::new(AccessErrorKind::ResourceUnavailable, format!("no property {pid} on {object:?}")))
    }

    async fn function_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        _data: &[u8],
        _read: bool,
    ) -> AccessResult<Vec<u8>> {
        Err(AccessError::new(AccessErrorKind::ResourceUnavailable, format!("no property {pid} on {object:?}")))
    }

    async fn set_rf_coupler_frames(
        &mut self,
        coupler: zweidraehte_proto::address::IndividualAddress,
        unicast: Option<zweidraehte_download::access::RfFrames>,
        broadcast: Option<zweidraehte_download::access::RfFrames>,
    ) -> AccessResult<()> {
        self.calls.push(format!("coupler {coupler} frames {unicast:?} {broadcast:?}"));
        Ok(())
    }

    async fn keep_fast_reception(
        &mut self,
        seconds: u8,
        _credential: &zweidraehte_download::access::Credential,
    ) -> AccessResult<()> {
        self.calls.push(format!("fast reception {seconds}"));
        Ok(())
    }

    async fn restart(&mut self) -> AccessResult<()> {
        self.calls.push("restart".into());
        Ok(())
    }

    async fn master_reset(&mut self, erase_code: u8, _channel: u8) -> AccessResult<u16> {
        self.calls.push(format!("master reset {erase_code}"));
        Ok(0)
    }

    async fn authorize(&mut self, _key: u32) -> AccessResult<u8> {
        Ok(0)
    }

    async fn write_key(&mut self, level: u8, _key: u32) -> AccessResult<u8> {
        Ok(level)
    }

    async fn write_tool_key(&mut self, _key: [u8; 16]) -> AccessResult<()> {
        Ok(())
    }

    async fn read_adc(&mut self, _channel: u8, _count: u8) -> AccessResult<u16> {
        Ok(0)
    }

    async fn delay(&mut self, _milliseconds: u32) {}
}

/// Execute the build's procedure on `device` from a plain session.
async fn execute(
    catalog: &MasterData,
    profile: &zweidraehte_download::DeviceProfile,
    build: Build,
    device: &mut Recording,
) -> Result<zweidraehte_download::interp::Executed, zweidraehte_download::interp::ExecutionError> {
    let mut image = build.image.unwrap_or_default();
    let procedure = build.procedure.expect("the download has a procedure");
    zweidraehte_download::interp::execute(
        &procedure,
        &mut image,
        profile,
        &PropertyTypes::from_master_data(catalog),
        device,
        ExecutionOptions::default(),
    )
    .await
}

#[tokio::test]
async fn the_built_procedure_writes_the_product_image() {
    let catalog = catalog(false);
    let device = device(&catalog);
    let (profile, build) = build(&catalog, &device);

    let image = build.image.as_ref().expect("the device has an application");
    let segment = image.iter().find(|segment| segment.location().start() == 0x100).expect("the segment is imaged");

    assert_eq!(segment.data(), [1, 2, 3, 4]);

    let mut target = Recording::default();
    execute(&catalog, &profile, build, &mut target).await.expect("the procedure completes");

    assert_eq!(target.calls, ["connect", "write 0x100 01020304 verify=false", "disconnect"]);
}

#[tokio::test]
async fn the_masks_document_decides_how_the_image_is_written() {
    // The same product bound to a document whose write verifies is written
    // optimistically: the erased device is read first, then only the
    // differing bytes are written, verified.
    let catalog = catalog(true);
    let device = device(&catalog);
    let (profile, build) = build(&catalog, &device);

    let mut target = Recording::default();
    execute(&catalog, &profile, build, &mut target).await.expect("the procedure completes");

    assert_eq!(target.calls, ["connect", "read 0x100 4", "write 0x100 01020304 verify=true", "disconnect"]);
}

#[tokio::test]
async fn a_refused_write_ends_the_procedure_at_its_control() {
    let catalog = catalog(false);
    let device = device(&catalog);
    let (profile, build) = build(&catalog, &device);

    let mut target = Recording { refuse_writes: true, ..Default::default() };
    let error = execute(&catalog, &profile, build, &mut target).await.expect_err("the write is refused");

    assert_eq!(error.control, 1);
    assert_eq!(error.kind, ExecutionErrorKind::Access(AccessErrorKind::WriteProtected));

    // Nothing is rolled back and the connection is left as it was.
    assert_eq!(target.calls.last().map(String::as_str), Some("write 0x100 01020304 verify=false"));
}

/// The bus implementation offers the same services the interpreter runs
/// against.
#[allow(dead_code)]
fn bus_device_management_runs_procedures(bus: &zweidraehte_client::KnxBus) -> impl DeviceManagement + '_ {
    BusDeviceManagement::new(bus, ADDRESS)
}
