//! An import of a file that is made here: a push button with a page for each
//! of its channels, and a KNX/IP interface, both of them secured.

use std::io::{Cursor, Write as _};
use std::path::PathBuf;

use zip::ZipWriter;
use zip::write::SimpleFileOptions;
use zweidraehte_project::{KeyId, KeyKind, KeyScope, ObjectTexts, ParamValue, ProjectDevice, SenderIdentity};

use super::*;
use crate::ProjectEditor;
use crate::document::PreparedProduct;
use crate::ets_export::tests::{export, read};

const HEAD: &str = r#"<KNX CreatedBy="zweidraehte" ToolVersion="1" xmlns="http://knx.org/xml/project/23">"#;

/// The document that has `content` for the manufacturer.
fn manufacturer(content: &str) -> String {
    format!(r#"{HEAD}<ManufacturerData><Manufacturer RefId="M-00FA">{content}</Manufacturer></ManufacturerData></KNX>"#)
}

/// The object of a page is there while the level of the page is not 0, and from
/// level 5 on there is another one, in a module inside that of the page. The
/// light can be set while there is one page only. Nobody can set the place of the
/// tile, which is for a tool of the manufacturer, and the product itself says
/// what the mode is. A new device starts with a day.
fn button_program() -> String {
    manufacturer(
        r##"<ApplicationPrograms><ApplicationProgram Id="M-00FA_A-1" ApplicationNumber="1" ApplicationVersion="1" ProgramType="ApplicationProgram" MaskVersion="MV-07B0" Name="Push button" LoadProcedureStyle="ProductProcedure" PeiType="0" DefaultLanguage="en-US" DynamicTableManagement="false" Linkable="false" IsSecureEnabled="true">
  <Static>
    <Code/>
    <ParameterTypes>
      <ParameterType Id="M-00FA_A-1_PT-N8" Name="N8"><TypeNumber SizeInBit="8" Type="unsignedInt" minInclusive="0" maxInclusive="10"/></ParameterType>
      <ParameterType Id="M-00FA_A-1_PT-TEXT" Name="Text"><TypeText SizeInBit="32"/></ParameterType>
      <ParameterType Id="M-00FA_A-1_PT-RGB" Name="RGB"><TypeColor Space="RGB"/></ParameterType>
    </ParameterTypes>
    <Parameters>
      <Parameter Id="M-00FA_A-1_P-1" Name="Pages" ParameterType="M-00FA_A-1_PT-N8" Text="Pages" Value="1"/>
      <Parameter Id="M-00FA_A-1_P-2" Name="Label" ParameterType="M-00FA_A-1_PT-TEXT" Text="Label" Value=""/>
      <Parameter Id="M-00FA_A-1_P-3" Name="Light" ParameterType="M-00FA_A-1_PT-RGB" Text="Light" Value="#000000"/>
      <Parameter Id="M-00FA_A-1_P-4" Name="Tile" ParameterType="M-00FA_A-1_PT-N8" Text="" Access="None" Value="0"/>
      <Parameter Id="M-00FA_A-1_P-5" Name="Mode" ParameterType="M-00FA_A-1_PT-N8" Text="" Access="None" Value="0"/>
      <Parameter Id="M-00FA_A-1_P-6" Name="Day" ParameterType="M-00FA_A-1_PT-TEXT" Text="Day" Value="" InitialValue="Mo"/>
    </Parameters>
    <ParameterRefs>
      <ParameterRef Id="M-00FA_A-1_P-1_R-1" RefId="M-00FA_A-1_P-1"/>
      <ParameterRef Id="M-00FA_A-1_P-2_R-2" RefId="M-00FA_A-1_P-2"/>
      <ParameterRef Id="M-00FA_A-1_P-3_R-3" RefId="M-00FA_A-1_P-3"/>
      <ParameterRef Id="M-00FA_A-1_P-4_R-4" RefId="M-00FA_A-1_P-4"/>
      <ParameterRef Id="M-00FA_A-1_P-5_R-5" RefId="M-00FA_A-1_P-5"/>
      <ParameterRef Id="M-00FA_A-1_P-6_R-6" RefId="M-00FA_A-1_P-6"/>
    </ParameterRefs>
    <Allocators><Allocator Id="M-00FA_A-1_L-1" Name="Objects" Start="10" maxInclusive="99"/></Allocators>
  </Static>
  <ModuleDefs><ModuleDef Id="M-00FA_A-1_MD-1" Name="Page">
    <Arguments><Argument Id="M-00FA_A-1_MD-1_A-1" Name="Base" Allocates="1"/></Arguments>
    <Static>
      <Parameters><Parameter Id="M-00FA_A-1_MD-1_P-1" Name="Level" ParameterType="M-00FA_A-1_PT-N8" Text="Level" Value="0"/></Parameters>
      <ParameterRefs><ParameterRef Id="M-00FA_A-1_MD-1_P-1_R-1" RefId="M-00FA_A-1_MD-1_P-1"/></ParameterRefs>
      <ComObjects><ComObject Id="M-00FA_A-1_MD-1_O-1" Name="Switch" Text="Switch" Number="0" FunctionText="Switch" ObjectSize="1 Bit" ReadFlag="Disabled" WriteFlag="Enabled" CommunicationFlag="Enabled" TransmitFlag="Enabled" UpdateFlag="Disabled" ReadOnInitFlag="Disabled" BaseNumber="M-00FA_A-1_MD-1_A-1"/></ComObjects>
      <ComObjectRefs><ComObjectRef Id="M-00FA_A-1_MD-1_O-1_R-1" RefId="M-00FA_A-1_MD-1_O-1" DatapointType="DPST-1-1"/></ComObjectRefs>
    </Static>
    <SubModuleDefs><ModuleDef Id="M-00FA_A-1_MD-1_SM-1" Name="Status">
      <Arguments><Argument Id="M-00FA_A-1_MD-1_SM-1_A-1" Name="Base"/></Arguments>
      <Static>
        <ComObjects><ComObject Id="M-00FA_A-1_MD-1_SM-1_O-1" Name="Status" Text="Status" Number="0" FunctionText="Status" ObjectSize="1 Bit" ReadFlag="Disabled" WriteFlag="Enabled" CommunicationFlag="Enabled" TransmitFlag="Enabled" UpdateFlag="Disabled" ReadOnInitFlag="Disabled" BaseNumber="M-00FA_A-1_MD-1_SM-1_A-1"/></ComObjects>
        <ComObjectRefs><ComObjectRef Id="M-00FA_A-1_MD-1_SM-1_O-1_R-1" RefId="M-00FA_A-1_MD-1_SM-1_O-1" DatapointType="DPST-1-1"/></ComObjectRefs>
      </Static>
      <Dynamic><Channel Id="M-00FA_A-1_MD-1_SM-1_CH-1" Name="Status" Number="1"><ComObjectRefRef RefId="M-00FA_A-1_MD-1_SM-1_O-1_R-1"/></Channel></Dynamic>
    </ModuleDef></SubModuleDefs>
    <Dynamic><ParameterBlock Id="M-00FA_A-1_MD-1_PB-1" Text="Page">
      <ParameterRefRef RefId="M-00FA_A-1_MD-1_P-1_R-1"/>
      <choose ParamRefId="M-00FA_A-1_MD-1_P-1_R-1"><when test="&gt;0"><ComObjectRefRef RefId="M-00FA_A-1_MD-1_O-1_R-1"/></when><when test="&gt;=5">
        <Module Id="M-00FA_A-1_MD-1_SM-1_M-3" RefId="M-00FA_A-1_MD-1_SM-1"><NumericArg RefId="M-00FA_A-1_MD-1_SM-1_A-1" Value="50" BaseValue="M-00FA_A-1_MD-1_A-1"/></Module>
      </when></choose>
    </ParameterBlock></Dynamic>
  </ModuleDef></ModuleDefs>
  <Dynamic><ChannelIndependentBlock><ParameterBlock Id="M-00FA_A-1_PB-1" Text="General">
    <ParameterRefRef RefId="M-00FA_A-1_P-1_R-1"/>
    <ParameterRefRef RefId="M-00FA_A-1_P-2_R-2"/>
    <ParameterRefRef RefId="M-00FA_A-1_P-4_R-4"/>
    <ParameterRefRef RefId="M-00FA_A-1_P-5_R-5"/>
    <ParameterRefRef RefId="M-00FA_A-1_P-6_R-6"/>
    <Assign TargetParamRefRef="M-00FA_A-1_P-5_R-5" Value="3"/>
    <choose ParamRefId="M-00FA_A-1_P-1_R-1"><when test="1"><ParameterRefRef RefId="M-00FA_A-1_P-3_R-3"/></when></choose>
    <Repeat Id="M-00FA_A-1_X-1" Name="" ParameterRefId="M-00FA_A-1_P-1_R-1">
      <Module Id="M-00FA_A-1_MD-1_M-1" RefId="M-00FA_A-1_MD-1"><NumericArg RefId="M-00FA_A-1_MD-1_A-1" AllocatorRefId="M-00FA_A-1_L-1"/></Module>
    </Repeat>
  </ParameterBlock></ChannelIndependentBlock></Dynamic>
</ApplicationProgram></ApplicationPrograms>"##,
    )
}

fn interface_program() -> String {
    manufacturer(
        r#"<ApplicationPrograms><ApplicationProgram Id="M-00FA_A-2" ApplicationNumber="2" ApplicationVersion="1" ProgramType="ApplicationProgram" MaskVersion="MV-57B0" Name="Interface" LoadProcedureStyle="ProductProcedure" PeiType="0" DefaultLanguage="en-US" DynamicTableManagement="false" Linkable="false" IPConfig="Tool" AdditionalAddressesCount="2" IsSecureEnabled="true" MaxUserEntries="3" MaxTunnelingUserEntries="2"><Static><Code/></Static></ApplicationProgram></ApplicationPrograms>"#,
    )
}

fn hardware() -> String {
    let hardware = |number: u8, medium: &str, is_ip: bool| {
        format!(
            r#"<Hardware Id="M-00FA_H-{number}" Name="Hardware" SerialNumber="{number}" VersionNumber="1" HasIndividualAddress="true" HasApplicationProgram="true" IsIPEnabled="{is_ip}"><Products><Product Id="M-00FA_H-{number}_P-1" Text="Product {number}" OrderNumber="{number}" IsRailMounted="false" DefaultLanguage="en-US"/></Products><Hardware2Programs><Hardware2Program Id="M-00FA_H-{number}_HP-1" MediumTypes="{medium}"><ApplicationProgramRef RefId="M-00FA_A-{number}"/></Hardware2Program></Hardware2Programs></Hardware>"#
        )
    };

    manufacturer(&format!("<Hardware>{}{}</Hardware>", hardware(1, "MT-0", false), hardware(2, "MT-5", true)))
}

/// The entries that the devices were chosen from.
fn catalogue() -> String {
    let item = |number: u8| {
        format!(
            r#"<CatalogItem Id="M-00FA_H-{number}_HP-1_CI-{number}-1" Name="Product {number}" Number="{number}" ProductRefId="M-00FA_H-{number}_P-1" Hardware2ProgramRefId="M-00FA_H-{number}_HP-1" DefaultLanguage="en-US"/>"#
        )
    };

    manufacturer(&format!(
        r#"<Catalog><CatalogSection Id="M-00FA_CS-1" Name="All" Number="1" DefaultLanguage="en-US">{}{}</CatalogSection></Catalog>"#,
        item(1),
        item(2)
    ))
}

const INFORMATION: &str = r#"<Project Id="P-0001"><ProjectInformation Name="House" Comment="By the lake" ProjectNumber="7" ProjectStart="2026-01-31T10:00:00Z" GroupAddressStyle="TwoLevel"><ToDoItems><ToDoItem Description="Paint" ObjectPath="1.1" Status="Accomplished"/></ToDoItems><DeviceCertificates>
  <DeviceCertificate SerialNumber="APoAAAAB" FDSK="AAECAwQFBgcICQoLDA0ODw=="/>
  <DeviceCertificate SerialNumber="APoAAAAJ" FDSK="AAECAwQFBgcICQoLDA0ODw=="/>
</DeviceCertificates></ProjectInformation></Project>"#;

const TOPOLOGY: &str = r#"<Area Address="1" Name="Ground">
  <Line Address="0" Name="Backbone"><Segment Number="0" MediumTypeRefId="MT-5">
    <DeviceInstance Id="P-0001-0_DI-3" Address="1" Name="Interface" ProductRefId="M-00FA_H-2_P-1" Hardware2ProgramRefId="M-00FA_H-2_HP-1" SerialNumber="APoAAAAC">
      <AdditionalAddresses><Address Address="2" Name="Tablet"/><Address Address="3"/><Address Address="4" Name="Too many"/></AdditionalAddresses>
      <IPConfig Assign="Fixed" IPAddress="192.0.2.7" SubnetMask="255.255.255.0" DefaultGateway="192.0.2.1" MACAddress="00:00:5E:00:53:01"/>
      <Security ToolKey="AAECAwQFBgcICQoLDA0ODw==" DeviceAuthenticationCode="authentic" DeviceManagementPassword="managing"/>
      <BusInterfaces><BusInterface RefId="M-00FA_A-2_BI-2" Password="tunnel two" Name="Panel"><Connectors><Connector GroupAddressRefId="P-0001-0_GA-1"/></Connectors></BusInterface><BusInterface RefId="M-00FA_A-2_BI-1" Password="tunnel one"/></BusInterfaces>
    </DeviceInstance>
    <DeviceInstance Id="P-0001-0_DI-8" Address="9" Name="Open interface" Broken="true" InstallationHints="Mind the step" ProductRefId="M-00FA_H-2_P-1" Hardware2ProgramRefId="M-00FA_H-2_HP-1">
      <IPConfig IPAddress="192.0.2.8" MACAddress="00:00:5E:00:53:02"/>
      <Security DeviceAuthenticationCode="unused" DeviceManagementPassword="unused" DeviceManagementPasswordHash="AAEC" LoadedDeviceManagementPasswordHash="AAEC"/>
      <BusInterfaces><BusInterface RefId="M-00FA_A-2_BI-2" Password="spare tunnel"/></BusInterfaces>
    </DeviceInstance>
  </Segment></Line>
  <Line Id="P-0001-0_L-2" Address="1" Name="Living" Description="Upstairs" CompletionStatus="Tested">
    <Segment Number="0" MediumTypeRefId="MT-0">
      <DeviceInstance Id="P-0001-0_DI-1" Address="2" Name="Küchentaster" ProductRefId="M-00FA_H-1_P-1" Hardware2ProgramRefId="M-00FA_H-1_HP-1" SerialNumber="APoAAAAB" IndividualAddressLoaded="true" ApplicationProgramLoaded="true" ParametersLoaded="true" CommunicationPartLoaded="true" MediumConfigLoaded="true" LastDownload="2026-01-01T10:00:00.1234567Z" LastUsedAPDULength="55" ReadMaxAPDULength="240" CheckSums="AQ==" LoadedImage="Ag==">
        <ParameterInstanceRefs>
          <ParameterInstanceRef RefId="M-00FA_A-1_MD-1_M-1_MI-2_P-1_R-1" Value="5"/>
          <ParameterInstanceRef RefId="M-00FA_A-1_MD-1_M-1_MI-1_P-1_R-1" Value="0"/>
          <ParameterInstanceRef RefId="M-00FA_A-1_P-1_R-1" Value="2"/>
          <ParameterInstanceRef RefId="M-00FA_A-1_P-2_R-2" Value="Küüü"/>
          <ParameterInstanceRef RefId="M-00FA_A-1_P-3_R-3" Value="0B0E0F"/>
          <ParameterInstanceRef RefId="M-00FA_A-1_P-4_R-4" Value="7"/>
          <ParameterInstanceRef RefId="M-00FA_A-1_P-5_R-5" Value="3"/>
          <ParameterInstanceRef RefId="M-00FA_A-1_P-6_R-6" Value="Mo"/>
          <ParameterInstanceRef RefId="M-00FA_A-1_P-9_R-9" Value="1"/>
        </ParameterInstanceRefs>
        <ComObjectInstanceRefs>
          <ComObjectInstanceRef RefId="MD-1_M-1_MI-2_O-1_R-1" Links="GA-5 GA-1 GA-5" ReadFlag="Enabled" Text="Ceiling" FunctionText="On and off" DatapointType="DPST-1-1"/>
          <ComObjectInstanceRef RefId="MD-1_M-1_MI-1_O-1_R-1" Links="GA-1"/>
          <ComObjectInstanceRef RefId="MD-1_M-1_MI-2_SM-1_M-3_MI-1_SM-1_O-1_R-1" Links="GA-5"/>
        </ComObjectInstanceRefs>
        <ModuleInstances>
          <ModuleInstance Id="MD-1_M-1_MI-1" RefId="MD-1_M-1" RepeatIndex="70x1 71x1"/>
          <ModuleInstance Id="MD-1_M-1_MI-2" RefId="MD-1_M-1" RepeatIndex="70x2 71x1"/>
          <ModuleInstance Id="MD-1_M-1_MI-2_SM-1_M-3_MI-1" RefId="MD-1_M-1" RepeatIndex="70x2 71x1 9x1"/>
        </ModuleInstances>
        <Security ToolKey="AAECAwQFBgcICQoLDA0ODw==" LoadedToolKey="AAECAwQFBgcICQoLDA0ODw==" SequenceNumber="4711"/>
      </DeviceInstance>
      <DeviceInstance Id="P-0001-0_DI-2" Name="Küchentaster" ProductRefId="M-00FA_H-1_P-1" Hardware2ProgramRefId="M-00FA_H-1_HP-1"/>
      <DeviceInstance Id="P-0001-0_DI-4" Address="12" Name="Stranger" ProductRefId="M-00FA_H-9_P-1" Hardware2ProgramRefId="M-00FA_H-9_HP-1"/>
      <BusAccess Name="Router North" Edi="0f8fad5b-d9cb-469f-a165-70867728950e" Parameter="Type=IpTunneling;HostAddress=192.0.2.21;IpPort=3672;Name=Router North"/>
    </Segment>
    <Segment Number="1" MediumTypeRefId="MT-0">
      <DeviceInstance Id="P-0001-0_DI-5" Address="1" Name="Landing" ProductRefId="M-00FA_H-1_P-1" Hardware2ProgramRefId="M-00FA_H-1_HP-1"/>
      <DeviceInstance Id="P-0001-0_DI-7" Address="2" Name="Double" ProductRefId="M-00FA_H-1_P-1" Hardware2ProgramRefId="M-00FA_H-1_HP-1"/>
    </Segment>
  </Line>
</Area><UnassignedDevices><DeviceInstance Id="P-0001-0_DI-6" Name="Spare" ProductRefId="M-00FA_H-1_P-1" Hardware2ProgramRefId="M-00FA_H-1_HP-1">
  <ParameterInstanceRefs><ParameterInstanceRef RefId="M-00FA_A-1_MD-1_M-1_MI-1_P-1_R-1" Value="1"/></ParameterInstanceRefs>
  <ComObjectInstanceRefs><ComObjectInstanceRef RefId="MD-1_M-1_MI-1_O-1_R-1" Links="GA-5"/></ComObjectInstanceRefs>
  <ModuleInstances><ModuleInstance Id="MD-1_M-1_MI-1" RefId="MD-1_M-1" RepeatIndex="70x1 71x1"/></ModuleInstances>
</DeviceInstance></UnassignedDevices>"#;

const BUILDING: &str = r#"<Space Type="Building" Name="House"><Space Type="BuildingPart" Name="Annex"><Space Type="Room" Name="Kitchen" Number="0.1" Usage="tag:kitchen" DefaultLine="P-0001-0_L-2"><Function Id="P-0001-0_F-1" Type="FT-1" Name="Light"><GroupAddressRef RefId="P-0001-0_GA-1" Role="SwitchOnOff" Name="On"/><GroupAddressRef RefId="P-0001-0_GA-9"/></Function><DeviceInstanceRef RefId="P-0001-0_DI-1"/><DeviceInstanceRef RefId="P-0001-0_DI-6"/></Space></Space></Space>"#;

const GROUPS: &str = r#"<GroupRange RangeStart="1" RangeEnd="2047" Name="Lights" Description="All of them"><GroupRange RangeStart="1" RangeEnd="255" Name="Switching" Unfiltered="true">
  <GroupAddress Id="P-0001-0_GA-1" Address="1" Name="Kitchen" DatapointType="DPST-1-1" Key="AAECAwQFBgcICQoLDA0ODw=="/>
  <GroupAddress Id="P-0001-0_GA-5" Address="2" Name="Kitchen" DatapointType="DPT-1" Security="Off"/>
</GroupRange><GroupRange RangeStart="300" RangeEnd="310" Name="Odd"/></GroupRange>"#;

/// The masks of both products, as far as their downloads need them.
fn master_data() -> String {
    // The group communication of a device is what its download has to write.
    let tables = ["Address", "Association", "Object"].into_iter().zip(1..).map(|(name, object)| {
        format!(
            r#"<Resource Name="Group{name}Table" Access="remote" MgmtStyle="lsm"><Location AddressSpace="RelativeMemory" InterfaceObjectRef="{object}" PropertyID="7" StartAddress="0"/><ResourceType Length="2" Flavour="{flavour}Table_SystemB"/><AccessRights Read="Configuration" Write="Configuration"/></Resource>"#,
            flavour = if name == "Object" { "GroupObject" } else { name }
        )
    });
    let tables: String = tables.collect();
    let mask = |id: &str, number: u16, medium: &str| {
        format!(
            r#"<MaskVersion Id="{id}" MaskVersion="{number}" Name="System B" ManagementModel="SystemB" MediumTypeRefId="{medium}"><HawkConfigurationData>
              <Features><Feature Name="PropertyMappedLsms" Value="1"/><Feature Name="FirstAppObjectIdx" Value="6"/></Features><Resources>{tables}</Resources>
            </HawkConfigurationData></MaskVersion>"#
        )
    };

    format!(
        r#"{HEAD}<MasterData Id="MD" Version="7"><MaskVersions>{}{}</MaskVersions></MasterData></KNX>"#,
        mask("MV-07B0", 1968, "MT-0"),
        mask("MV-57B0", 22448, "MT-5")
    )
}

/// Where [`file`] puts the Master Data, so that no test looks for a newer one.
pub(crate) fn master_data_beside(directory: &Path) -> PathBuf {
    directory.join("knx_master.xml")
}

/// The file, in a directory of its own. ETS has loaded the push button in the
/// kitchen and nothing else. An object of it is linked with a secured and an
/// open group address, which stops a download.
pub(crate) fn file() -> (tempfile::TempDir, PathBuf) {
    file_with(TOPOLOGY, GROUPS)
}

/// The file without that mistake, and without the KNX/IP interfaces: to derive
/// the keys of their passwords takes a test seconds.
pub(crate) fn sound_file() -> (tempfile::TempDir, PathBuf) {
    sound_file_with_loaded_key("AAECAwQFBgcICQoLDA0ODw==")
}

/// The same with `key` as the tool key that ETS has loaded.
pub(crate) fn sound_file_with_loaded_key(key: &str) -> (tempfile::TempDir, PathBuf) {
    let (_, living) = TOPOLOGY.split_once("</Line>").expect("the backbone is the first line");
    let living = living.replace(r#"LoadedToolKey="AAECAwQFBgcICQoLDA0ODw==""#, &format!(r#"LoadedToolKey="{key}""#));
    let topology = format!(r#"<Area Address="1" Name="Ground">{living}"#);

    file_with(&topology, &GROUPS.replace(r#"Key="AAECAwQFBgcICQoLDA0ODw==""#, r#"Security="Off""#))
}

fn file_with(topology: &str, groups: &str) -> (tempfile::TempDir, PathBuf) {
    let installation = format!(
        r#"<Project Id="P-0001"><Installations>
          <Installation Name="" BCUKey="305419896" IPRoutingMulticastAddress="224.0.23.12" IPRoutingBackboneKey="AAECAwQFBgcICQoLDA0ODw==" IPRoutingLatencyTolerance="1000" MulticastTTL="4" CompletionStatus="Editing">
            <Topology>{topology}</Topology><Locations>{BUILDING}</Locations>
            <Trades><Trade Name="Electric" Number="4"><Trade Name="Light"><DeviceInstanceRef RefId="P-0001-0_DI-1"/><DeviceInstanceRef RefId="P-0001-0_DI-6"/></Trade></Trade></Trades>
            <GroupAddresses><GroupRanges>{groups}</GroupRanges></GroupAddresses>
          </Installation>
          <Installation InstallationId="1" Name="Garage"/>
        </Installations></Project>"#
    );
    let files = [
        ("P-0001/project.xml", format!("{HEAD}{INFORMATION}</KNX>")),
        ("P-0001/0.xml", format!("{HEAD}{installation}</KNX>")),
        ("P-0001/UserFiles/Plan.txt", "The plan".to_owned()),
        ("knx_master.xml", master_data()),
        ("M-00FA/Hardware.xml", hardware()),
        ("M-00FA/Catalog.xml", catalogue()),
        ("M-00FA/M-00FA_A-1.xml", button_program()),
        ("M-00FA/M-00FA_A-2.xml", interface_program()),
    ];

    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for (path, contents) in files {
        writer.start_file(path, SimpleFileOptions::default()).expect("entry starts");
        writer.write_all(contents.as_bytes()).expect("entry writes");
    }

    let directory = tempfile::tempdir().expect("temporary directory");
    std::fs::write(master_data_beside(directory.path()), master_data()).expect("file is written");
    let path = directory.path().join("house.knxproj");
    std::fs::write(&path, writer.finish().expect("archive finishes").into_inner()).expect("file is written");

    (directory, path)
}

fn spelled(store: &ProjectStore, scope: KeyScope, kind: KeyKind) -> Option<String> {
    let keys = store.keys().expect("the project has keys");
    let found = keys.spelled([&KeyId { scope, kind }]).expect("the keys can be read").remove(0)?;

    Some(String::from_utf8(found.text.as_slice().to_vec()).expect("a key is text"))
}

#[test]
fn a_file_becomes_a_project_and_the_rest_is_reported() {
    let (directory, file) = file();
    let target = directory.path().join("imported").join("project.knx");
    std::fs::create_dir(target.parent().expect("it is in a directory")).expect("directory is made");

    let report = import_ets_project(&file, None, None, &target, Some(&master_data_beside(directory.path())))
        .expect("the file can be imported");
    assert_eq!((report.devices, report.nets, report.spaces, report.links), (7, 2, 3, 4));

    let editor = ProjectEditor::open(target.clone()).expect("the project opens");
    let project = editor.project();
    let device = |id: &str| -> &ProjectDevice {
        let id = ProjectDeviceId::new(id).expect("literal is an identifier");
        project.devices.get(&id).unwrap_or_else(|| panic!("no {id} in {}", project.source()))
    };
    let button = device("kuechentaster");

    // The second page is the one with the value and the links, whatever order
    // the file has them in. The first keeps its default, and its object is
    // hidden.
    let parameters: Vec<_> = button
        .parameters
        .iter()
        .map(|parameter| (parameter.id.rsplit("M-00FA_A-1_").next().unwrap_or_default(), parameter.value.clone()))
        .collect();
    let text = |text: &str| ParamValue::Text(text.into());
    // The tile has a value that nobody can set, and it reaches the device. The
    // mode and the day follow from the product.
    assert_eq!(parameters.len(), 4, "{parameters:?}");
    let tile = ("P-4_R-4", ParamValue::Integer(7));
    for expected in [("P-1_R-1", ParamValue::Integer(2)), ("P-2_R-2", text("Küüü")), tile] {
        assert!(parameters.contains(&expected), "{expected:?} in {parameters:?}");
    }
    let [hidden] = button.inactive_parameters.as_slice() else { panic!("{:?}", button.inactive_parameters) };
    assert_eq!((hidden.id.as_str(), &hidden.value), ("M-00FA_A-1_P-3_R-3", &text("#0B0E0F")));
    let paged = button.parameters.iter().find(|parameter| parameter.id.contains("::")).expect("a page has a value");
    assert!(paged.id.contains("[0000000002]::"), "{}", paged.id);
    assert_eq!(paged.value, ParamValue::Integer(5));

    let (number, object) = button.objects.first_key_value().expect("an object is linked");
    assert_eq!((button.objects.len(), *number, object.flags.read), (2, 11, Some(true)));
    let nets: Vec<_> = object.memberships.iter().map(|membership| membership.net.as_str()).collect();
    assert_eq!(nets, ["kitchen_2", "kitchen"], "the sending one is first");
    let types: Vec<_> = project.nets.values().map(|net| net.dpt.as_deref()).collect();
    assert_eq!(types, [Some("1.001"), Some("1")]);
    let status = button.objects.get(&61).expect("the one in the module inside the second page is linked");
    assert_eq!(status.memberships.len(), 1);
    let (id, hidden) = button.inactive_objects.first_key_value().expect("the object of the first page is kept");
    assert!(id.contains("[0000000001]::") && id.ends_with("_O-1_R-1"), "{id}");
    assert_eq!((button.inactive_objects.len(), hidden.memberships.len()), (1, 1));

    assert_eq!(button.location.as_ref().map(|space| space.as_str()), Some("kitchen"));
    let line = Some(SegmentRef::main(1, 1));
    let without_address = device("kuechentaster_2");
    assert_eq!((without_address.place, without_address.address), (line, None), "as it was in the file");
    let landing = device("landing");
    assert_eq!((landing.place, landing.address), (line, Some(IndividualAddress::new(1, 1, 1))));
    assert_eq!(device("double").address, None, "1.1.2 is the one of the push button");

    // It was on no line, and yet somebody has worked on it.
    let spare = device("spare");
    assert_eq!((spare.place, spare.address, spare.medium), (None, None, None));
    assert_eq!(spare.location.as_ref().map(|space| space.as_str()), Some("kitchen"));
    assert_eq!((spare.parameters.len(), spare.objects[&10].memberships.len()), (1, 1));

    assert_eq!(object.texts, ObjectTexts {
        name: Some("Ceiling".into()),
        function: Some("On and off".into()),
        description: None,
        dpt: Some("1.001".into()),
    });

    // What is there for the reader only.
    let named = |labels: &Labels| labels.name.clone().unwrap_or_default();
    let information = &project.information;
    assert_eq!((named(&information.labels).as_str(), information.number.as_deref()), ("House", Some("7")));
    assert_eq!(information.labels.completion, Completion::Editing);
    assert_eq!(information.group_address_style, GroupAddressStyle::TwoLevel);
    assert!(information.tasks[0].is_done);
    let kitchen = project.spaces.values().find(|space| space.id.as_str() == "kitchen").expect("it is there");
    assert_eq!((kitchen.details.usage.as_deref(), kitchen.details.default_line), (Some("tag:kitchen"), Some((1, 1))));
    let light = project.functions.values().next().expect("the kitchen has a light");
    assert_eq!((light.kind.as_str(), light.points.len(), light.points[0].net.as_str()), ("FT-1", 1, "kitchen"));
    let trade = &project.trades[&button.details.trades[0]];
    assert_eq!(
        (named(&trade.labels).as_str(), trade.parent.as_ref().map(TradeId::as_str)),
        ("Light", Some("electric"))
    );
    let tree = project.topology_tree();
    let living = &tree[0].lines[1];
    assert_eq!(
        (living.labels.description.as_deref(), living.labels.completion),
        (Some("Upstairs"), Completion::Tested)
    );
    let details = &device("open_interface").details;
    assert_eq!((details.is_broken, details.installation_hints.as_deref()), (true, Some("Mind the step")));

    let details = &device("interface").details;
    assert_eq!(details.interfaces.keys().collect::<Vec<_>>(), [&2], "the other one has a password only");
    assert_eq!((named(&details.interfaces[&2].labels).as_str(), details.interfaces[&2].nets.len()), ("Panel", 1));
    let tablet = IndividualAddress::new(1, 0, 2);
    assert_eq!(details.address_labels.keys().collect::<Vec<_>>(), [&tablet], "the third address is not taken");

    let interface = device("interface").ip.as_ref().expect("it is set up");
    assert_eq!(interface.assignment, IpAssignment::Fixed {
        address: [192, 0, 2, 7],
        subnet_mask: [255, 255, 255, 0],
        default_gateway: [192, 0, 2, 1],
    });
    assert_eq!(interface.multicast_ttl, 4);
    let security = interface.security.as_ref().expect("the product is secured");
    assert_eq!(
        (security.routing, security.device_management, security.tunnelling),
        (IpServiceSecurity::Plain, IpServiceSecurity::Secure, IpServiceSecurity::Secure),
        "the other interface could not follow secured routing"
    );

    let open = device("open_interface").ip.as_ref().expect("it is set up");
    let security = open.security.as_ref().expect("the product has IP Secure");
    assert_eq!(
        (security.routing, security.device_management, security.tunnelling),
        (IpServiceSecurity::Plain, IpServiceSecurity::Plain, IpServiceSecurity::Plain),
        "it has no tool key"
    );

    // The mistake below also keeps the devices from being compared. The reason
    // for that lists it once more.
    let is_about_loads = |note: &&ImportNote| matches!(note, ImportNote::ProgrammingNotCompared { .. });
    assert_eq!(report.notes.iter().filter(is_about_loads).count(), 1);
    let others = report.notes.iter().filter(|note| !is_about_loads(note));
    let mut notes: Vec<_> = others.map(ToString::to_string).collect();
    notes.sort();
    assert_eq!(notes, [
        "Stranger: not taken over: its product M-00FA_H-9_P-1 is missing from the file",
        // One address of the object is secured and the other is not. That is
        // as it was in the file, and has to be seen to.
        "device `kuechentaster`, object 11 belongs to nets with incompatible security policies; PID 61 is per object",
        "double: has no address now, because another device has 1.1.2 too",
        "function light: has a group address that is not in the file",
        "interface: does not take the additional addresses 1.0.4",
        "kuechentaster: parameter M-00FA_A-1_P-9_R-9 is not \"1\": the product does not have it",
        "segment 1.1/1 has no segment coupler; its devices are on the main segment now",
        "the installation \"Garage\" is not taken over",
        "the range \"Odd\" from 0/1/44 to 0/1/54 is neither a main nor a middle group",
    ]);
}

#[test]
fn the_keys_and_passwords_come_along() {
    let (directory, file) = file();
    let target = directory.path().join("project.knx");
    import_ets_project(&file, None, None, &target, Some(&master_data_beside(directory.path())))
        .expect("the file can be imported");

    let store = ProjectStore::open(&target).expect("the project opens");
    let key = "000102030405060708090A0B0C0D0E0F";
    let device = |id: &str| KeyScope::Device(id.into());
    let interface = || KeyScope::IpInterface("interface".into());
    let user = |id: u8| KeyScope::IpUser {
        interface: "interface".into(),
        user_id: id.try_into().expect("literal is not zero"),
    };

    assert_eq!(spelled(&store, device("kuechentaster"), KeyKind::ToolKey).as_deref(), Some(key));
    assert_eq!(spelled(&store, device("interface"), KeyKind::ToolKey).as_deref(), Some(key));
    assert_eq!(spelled(&store, KeyScope::Group("kitchen".into()), KeyKind::GroupKey).as_deref(), Some(key));
    assert_eq!(spelled(&store, KeyScope::Group("kitchen_2".into()), KeyKind::GroupKey), None);
    assert_eq!(spelled(&store, interface(), KeyKind::DeviceAuthenticationCode).as_deref(), Some("authentic"));
    assert_eq!(spelled(&store, user(1), KeyKind::IpPasswordHash).as_deref(), Some("managing"));
    assert_eq!(spelled(&store, user(2), KeyKind::IpPasswordHash).as_deref(), Some("tunnel one"));
    assert_eq!(spelled(&store, user(3), KeyKind::IpPasswordHash).as_deref(), Some("tunnel two"));

    // This one is not commissioned securely, and could be some day.
    let open = KeyScope::IpInterface("open_interface".into());
    assert_eq!(spelled(&store, open, KeyKind::DeviceAuthenticationCode).as_deref(), Some("unused"));
    let user = |user_id: u8| KeyScope::IpUser {
        interface: "open_interface".into(),
        user_id: user_id.try_into().expect("literal is not zero"),
    };
    assert_eq!(spelled(&store, user(1), KeyKind::IpPasswordHash).as_deref(), Some("unused"));
    assert_eq!(spelled(&store, user(3), KeyKind::IpPasswordHash).as_deref(), Some("spare tunnel"));

    // The number is of the device. What the tool sends is counted by itself.
    let state = store.state().expect("the project has a state");
    let button = SenderIdentity::ManagedSerial("00FA:00000001".into());
    assert_eq!(state.last_sent(&button), Some(4711));
    assert_eq!(state.client_next, 1);

    // One certificate is of a device in the project, and the other waits for
    // its device.
    let certificates = store.keys().expect("the project has keys").certificates().expect("they can be read");
    let certificates: Vec<_> = certificates.into_iter().map(|stored| (stored.scope, stored.serial)).collect();
    let spare = [0, 0xfa, 0, 0, 0, 9];
    assert_eq!(certificates, [
        (device("kuechentaster"), Some([0, 0xfa, 0, 0, 0, 1])),
        (KeyScope::SerialNumber(spare), Some(spare))
    ]);
}

#[test]
fn an_import_takes_the_place_of_nothing() {
    let (directory, file) = file();
    let target = directory.path().join("project.knx");

    let missing = import_ets_project(&file, None, Some(7), &target, Some(&master_data_beside(directory.path())));
    assert!(matches!(missing, Err(Error::NoInstallation(Some(7)))), "{missing:?}");
    assert!(!target.exists());

    let garage = import_ets_project(&file, None, Some(1), &target, Some(&master_data_beside(directory.path())))
        .expect("the other installation is empty");
    assert_eq!((garage.devices, garage.nets), (0, 0));

    let before = std::fs::read(&target).expect("the project is there");
    let again = import_ets_project(&file, None, None, &target, Some(&master_data_beside(directory.path())));
    assert!(matches!(&again, Err(Error::ProjectExists(path)) if *path == target), "{again:?}");
    assert_eq!(std::fs::read(&target).expect("the project is there"), before);
}

#[test]
fn an_interface_can_be_secured_later_and_opened_again() {
    // The mistake that stops a download would keep the project from being saved.
    let groups = GROUPS.replace(r#"Key="AAECAwQFBgcICQoLDA0ODw==""#, r#"Security="Off""#);
    // To derive the keys of the passwords takes seconds, and none is needed.
    let passwords = [
        r#"DeviceAuthenticationCode="authentic" DeviceManagementPassword="managing""#,
        r#"DeviceAuthenticationCode="unused" DeviceManagementPassword="unused""#,
        r#"Password="tunnel one""#,
        r#"Password="tunnel two""#,
        r#"Password="spare tunnel""#,
    ];
    let topology = passwords.iter().fold(TOPOLOGY.to_owned(), |topology, password| topology.replace(password, ""));
    let (directory, file) = file_with(&topology, &groups);
    let master_data = master_data_beside(directory.path());
    let target = directory.path().join("project").join("project.knx");
    std::fs::create_dir(target.parent().expect("it is in a directory")).expect("directory is made");
    import_ets_project(&file, None, None, &target, Some(&master_data)).expect("the file can be imported");

    let mut editor = ProjectEditor::open(&target).expect("the project opens");
    let [open, secured] =
        ["open_interface", "interface"].map(|id| ProjectDeviceId::new(id).expect("literal is an identifier"));
    for id in [&open, &secured] {
        let device = &editor.project().devices[id];
        let product = PreparedProduct::from_project(editor.project(), device, None, Some(&master_data))
            .expect("the product is there");
        editor.open_device(id, product).expect("device opens");
    }

    // This is how it comes from a file whose line routes securely.
    let side = editor.device(&open).expect("it is open").view().ip_side(Some(Medium::Ip)).expect("it is on KNX/IP");
    let mut ip = editor.project().devices[&open].ip.clone().expect("it is set up");
    ip.security = None;
    editor.set_ip_configuration(&open, "Cleared", ip, &side).expect("it needs no settings");

    editor.set_data_secure(&open, "Secured", true).expect("the product has it");
    let security = editor.project().devices[&open].ip.as_ref().and_then(|ip| ip.security.clone());
    let security = security.expect("it can follow its line now");
    assert_eq!(security.device_management, IpServiceSecurity::Plain, "nobody asked for that");

    // The key stays in the project, and ETS would take the device for a
    // secured one if it were in the file.
    editor.set_data_secure(&secured, "Opened", false).expect("the product has it");
    editor.save(None).expect("the project is saved");
    let store = ProjectStore::open(&target).expect("the project opens");
    assert!(spelled(&store, KeyScope::Device("interface".into()), KeyKind::ToolKey).is_some());

    let exported = directory.path().join("exported.knxproj");
    export(&target, &exported, None).expect("the project can be exported");
    let project = read(&exported, None);
    let backbone = &project.installations[0].areas[0].lines[0].segments[0].devices;
    let interface = backbone.iter().find(|device| device.address == Some(1)).expect("it is on the backbone");
    assert!(interface.tool_key.is_none());
}
