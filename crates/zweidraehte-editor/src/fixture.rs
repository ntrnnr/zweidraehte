//! A small project with two open devices, for the tests of this crate.
//!
//! Both devices are opened as the same product, which shows its only object
//! while its only parameter is 60. The packages the project names are not
//! there: nothing here loads one.

use std::fs;
use std::sync::Arc;

use zweidraehte_ets_files::product::SelectedProduct;
use zweidraehte_ets_files::runtime::model::ParameterValue;
use zweidraehte_ets_files::runtime::parser::parse_application_program;
use zweidraehte_project::{ProjectDeviceId, ProjectStore};

use crate::document::{DeviceSettings, PreparedProduct};
use crate::{ProductDocument, ProjectEditor};

pub(crate) const PROJECT: &str = r#"ga lights = 1/0/1
net lights : 1.001 { security authentication_confidentiality }
area 1 bench { line 1 main { medium tp1
  device button { product package:"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" catalog_item "button" address 1.1.10 data_secure enabled object 0 { on lights } }
  device relay { product package:"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" catalog_item "relay" address 1.1.20 data_secure enabled object 0 { on lights } }
} }
"#;

const PRODUCT: &str = r#"<KNX CreatedBy="zweidraehte" ToolVersion="0.1.0" xmlns="http://knx.org/xml/project/20">
  <ManufacturerData><Manufacturer RefId="M-00FA"><ApplicationPrograms>
    <ApplicationProgram Id="M-00FA_A-1" ApplicationNumber="1" ApplicationVersion="1" ProgramType="ApplicationProgram" MaskVersion="MV-0705" Name="Fixture" LoadProcedureStyle="ProductProcedure" PeiType="0" DefaultLanguage="de-DE" DynamicTableManagement="false" Linkable="false" IsSecureEnabled="true">
      <Static>
        <ParameterTypes>
          <ParameterType Id="M-00FA_A-1_PT-N8" Name="N8"><TypeNumber SizeInBit="8" Type="unsignedInt" minInclusive="0" maxInclusive="100"/></ParameterType>
        </ParameterTypes>
        <Parameters>
          <Parameter Id="M-00FA_A-1_P-1" Name="Level" ParameterType="M-00FA_A-1_PT-N8" Text="Level" Value="60"/>
          <Parameter Id="M-00FA_A-1_P-2" Name="Delay" ParameterType="M-00FA_A-1_PT-N8" Text="Delay" Value="0"/>
        </Parameters>
        <ParameterRefs>
          <ParameterRef Id="M-00FA_A-1_P-1_R-1" RefId="M-00FA_A-1_P-1"/>
          <ParameterRef Id="M-00FA_A-1_P-2_R-2" RefId="M-00FA_A-1_P-2"/>
        </ParameterRefs>
        <ComObjectTable>
          <ComObject Id="M-00FA_A-1_O-0" Name="Output" Text="Output" Number="0" FunctionText="Value" ObjectSize="1 Bit" CommunicationFlag="Enabled" TransmitFlag="Enabled" ReadFlag="Disabled" WriteFlag="Enabled" UpdateFlag="Enabled" ReadOnInitFlag="Disabled"/>
        </ComObjectTable>
        <ComObjectRefs>
          <ComObjectRef Id="M-00FA_A-1_O-0_R-1" RefId="M-00FA_A-1_O-0" DatapointType="DPST-1-1"/>
        </ComObjectRefs>
      </Static>
      <Dynamic>
        <Channel Id="M-00FA_A-1_CH-1" Name="Main">
          <ParameterBlock Id="M-00FA_A-1_PB-1" Text="Main">
            <ParameterRefRef RefId="M-00FA_A-1_P-1_R-1"/>
            <choose ParamRefId="M-00FA_A-1_P-1_R-1">
              <when test="60"><ComObjectRefRef RefId="M-00FA_A-1_O-0_R-1"/></when>
              <when test="70"><ParameterRefRef RefId="M-00FA_A-1_P-2_R-2"/></when>
            </choose>
          </ParameterBlock>
        </Channel>
      </Dynamic>
    </ApplicationProgram>
  </ApplicationPrograms></Manufacturer></ManufacturerData>
</KNX>"#;

pub(crate) const LEVEL: &str = "M-00FA_A-1_P-1_R-1";
/// Shown while the level is 60.
pub(crate) const OBJECT: &str = "M-00FA_A-1_O-0_R-1";
/// Shown while the level is 70.
pub(crate) const DELAY: &str = "M-00FA_A-1_P-2_R-2";

pub(crate) fn id(name: &str) -> ProjectDeviceId {
    ProjectDeviceId::new(name).expect("literal is an identifier")
}

pub(crate) fn product(settings: DeviceSettings) -> PreparedProduct {
    let master = r#"<KNX xmlns="http://knx.org/xml/project/20"><MasterData Version="1"/></KNX>"#;
    let selected = SelectedProduct::from_document(parse_application_program(PRODUCT).expect("product"), None, None)
        .expect("fixture selection")
        .bind_master_data(Arc::new(master.parse().expect("fixture Master Data")))
        .expect("fixture Master Data binds");

    ProductDocument::new(selected, None).prepare(settings, None, None).expect("product prepares")
}

pub(crate) fn open(editor: &mut ProjectEditor, name: &str) {
    let device = id(name);
    let settings = DeviceSettings::from_project(editor.project(), &editor.project().devices[&device]);
    editor.open_device(&device, product(settings)).expect("device opens");
}

/// The project of [`PROJECT`] on disk, with both devices open.
pub(crate) fn bench() -> (tempfile::TempDir, ProjectEditor) {
    let directory = tempfile::tempdir().expect("temporary directory");
    let path = directory.path().join("project.knx");
    fs::write(&path, PROJECT).expect("project is written");
    ProjectStore::open(&path).expect("store opens").initialize().expect("store initializes");

    let mut editor = ProjectEditor::open(path).expect("project opens");
    open(&mut editor, "button");
    open(&mut editor, "relay");

    (directory, editor)
}

pub(crate) fn set_level(editor: &mut ProjectEditor, name: &str, level: i64) -> crate::Result<bool> {
    editor.edit_device(&id(name), format!("Changed {name}"), |product| {
        product.set_parameter(LEVEL, ParameterValue::Integer(level))
    })
}

pub(crate) fn level(editor: &ProjectEditor, name: &str) -> Option<ParameterValue> {
    editor.device(&id(name)).expect("device is open").view().device.get_parameter_value(LEVEL).cloned()
}

pub(crate) fn links(editor: &ProjectEditor, name: &str) -> String {
    editor.device(&id(name)).expect("device is open").format_group_address(0)
}
