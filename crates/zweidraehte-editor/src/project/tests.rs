//! Edits of a project with several open devices.
//!
//! Both devices of the fixture are opened as the same small product, which
//! shows its only object while its only parameter is 60. The packages the
//! project names are not there: nothing here loads one.

use std::fs;
use std::sync::Arc;

use zweidraehte_ets_files::product::SelectedProduct;
use zweidraehte_ets_files::runtime::model::ParameterValue;
use zweidraehte_ets_files::runtime::parser::parse_application_program;
use zweidraehte_project::{NetId, ObjectFlagOverrides, ProjectDeviceId, ProjectStore};
use zweidraehte_proto::address::GroupAddress;

use super::render::draft_net;
use super::{ProjectEditor, SerialUpdates};
use crate::ProductDocument;
use crate::document::{DeviceSettings, PreparedProduct};
use crate::keys::EditableKey;
use crate::topology::TopologyAction;

const PROJECT: &str = r#"ga lights = 1/0/1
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
        </Parameters>
        <ParameterRefs>
          <ParameterRef Id="M-00FA_A-1_P-1_R-1" RefId="M-00FA_A-1_P-1"/>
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
            </choose>
          </ParameterBlock>
        </Channel>
      </Dynamic>
    </ApplicationProgram>
  </ApplicationPrograms></Manufacturer></ManufacturerData>
</KNX>"#;

const LEVEL: &str = "M-00FA_A-1_P-1_R-1";

fn id(name: &str) -> ProjectDeviceId {
    ProjectDeviceId::new(name).expect("literal is an identifier")
}

fn product(settings: DeviceSettings) -> PreparedProduct {
    let master = r#"<KNX xmlns="http://knx.org/xml/project/20"><MasterData Version="1"/></KNX>"#;
    let selected = SelectedProduct::from_document(parse_application_program(PRODUCT).expect("product"), None, None)
        .expect("fixture selection")
        .bind_master_data(Arc::new(master.parse().expect("fixture Master Data")))
        .expect("fixture Master Data binds");

    ProductDocument::new(selected, None).prepare(settings, None, None).expect("product prepares")
}

fn open(editor: &mut ProjectEditor, name: &str) {
    let device = id(name);
    let settings = DeviceSettings::from_project(editor.project(), &editor.project().devices[&device]);
    editor.open_device(&device, product(settings)).expect("device opens");
}

/// The project of [`PROJECT`] on disk, with both devices open.
fn bench() -> (tempfile::TempDir, ProjectEditor) {
    let directory = tempfile::tempdir().expect("temporary directory");
    let path = directory.path().join("project.knx");
    fs::write(&path, PROJECT).expect("project is written");
    ProjectStore::open(&path).expect("store opens").initialize().expect("store initializes");

    let mut editor = ProjectEditor::open(path).expect("project opens");
    open(&mut editor, "button");
    open(&mut editor, "relay");

    (directory, editor)
}

fn set_level(editor: &mut ProjectEditor, name: &str, level: i64) -> crate::Result<bool> {
    editor.edit_device(&id(name), format!("Changed {name}"), |product| {
        product.set_parameter(LEVEL, ParameterValue::Integer(level))
    })
}

fn level(editor: &ProjectEditor, name: &str) -> Option<ParameterValue> {
    editor.device(&id(name)).expect("device is open").view().device.get_parameter_value(LEVEL).cloned()
}

fn links(editor: &ProjectEditor, name: &str) -> String {
    editor.device(&id(name)).expect("device is open").format_group_address(0)
}

#[test]
fn an_edit_of_one_device_is_in_the_draft_at_once_and_leaves_the_others_alone() {
    let (_directory, mut editor) = bench();
    let relay = editor.device(&id("relay")).expect("relay is open").revision();

    assert!(!editor.has_unsaved_edits());
    set_level(&mut editor, "button", 42).expect("level is in range");

    assert!(editor.has_unsaved_edits());
    assert_eq!(editor.project().devices["button"].parameters.len(), 1);
    assert!(editor.project().devices["relay"].parameters.is_empty());
    assert_eq!(editor.device(&id("relay")).expect("relay is open").revision(), relay);

    // Setting the value it has already is no edit.
    set_level(&mut editor, "button", 42).expect("level is in range");
    editor.undo().expect("undo").expect("one edit");
    assert_eq!(editor.undo_label(), None);
}

#[test]
fn an_edit_of_a_net_reaches_every_open_device_on_it() {
    let (_directory, mut editor) = bench();
    set_level(&mut editor, "button", 60).expect("level is in range");

    let net = NetId::new("lights").expect("literal is an identifier");
    let mut draft = draft_net(&editor.project().nets[&net]);
    draft.address = GroupAddress::from_three_level(7, 1, 1);
    editor.edit_project("Moved lights", |project| project.render_net_update(&draft)).expect("address is free");

    assert_eq!(links(&editor, "button"), "7/1/1");
    assert_eq!(links(&editor, "relay"), "7/1/1");

    editor.undo().expect("undo").expect("one edit");
    assert_eq!(links(&editor, "button"), "1/0/1");
    assert_eq!(links(&editor, "relay"), "1/0/1");
}

#[test]
fn undo_and_redo_go_through_the_edits_of_all_devices_in_order() {
    let (_directory, mut editor) = bench();
    set_level(&mut editor, "button", 42).expect("level is in range");
    set_level(&mut editor, "relay", 17).expect("level is in range");

    assert_eq!(editor.undo().expect("undo").as_deref(), Some("Changed relay"));
    assert_eq!(level(&editor, "relay"), Some(ParameterValue::Integer(60)));
    assert_eq!(level(&editor, "button"), Some(ParameterValue::Integer(42)));

    assert_eq!(editor.undo().expect("undo").as_deref(), Some("Changed button"));
    assert_eq!(level(&editor, "button"), Some(ParameterValue::Integer(60)));
    assert!(!editor.has_unsaved_edits(), "everything is taken back");
    assert_eq!(editor.undo().expect("undo"), None);

    assert_eq!(editor.redo_label(), Some("Changed button"));
    editor.redo().expect("redo").expect("first edit");
    editor.redo().expect("redo").expect("second edit");
    assert_eq!(level(&editor, "relay"), Some(ParameterValue::Integer(17)));

    // A new edit replaces what could have been made again.
    editor.undo().expect("undo").expect("second edit");
    set_level(&mut editor, "relay", 18).expect("level is in range");
    assert_eq!(editor.redo_label(), None);
}

#[test]
fn a_refused_edit_puts_the_device_back() {
    let (_directory, mut editor) = bench();
    set_level(&mut editor, "button", 42).expect("level is in range");
    let source = editor.project().source().to_owned();

    set_level(&mut editor, "button", 200).expect_err("the type ends at 100");

    assert_eq!(level(&editor, "button"), Some(ParameterValue::Integer(42)));
    assert_eq!(links(&editor, "button"), "1/0/1");
    assert_eq!(editor.project().source(), source);

    editor.undo().expect("undo").expect("the edit before it");
    assert_eq!(editor.undo_label(), None, "a refused edit is no step");
}

#[test]
fn a_device_whose_linked_object_is_hidden_opens_and_keeps_the_link() {
    let (_directory, mut editor) = bench();
    set_level(&mut editor, "button", 42).expect("level is in range");
    editor.close_device(&id("button"));
    open(&mut editor, "button");

    assert!(editor.ensure_com_objects(&id("button")));
    let button = editor.device(&id("button")).expect("button is open");
    assert!(button.view().com_object_rows.is_empty(), "42 hides the object");
    assert_eq!(links(&editor, "button"), "1/0/1");

    set_level(&mut editor, "button", 60).expect("level is in range");
    assert!(!editor.project().devices["button"].objects[&0].memberships.is_empty());
}

#[test]
fn undo_keeps_the_serial_numbers_learned_since() {
    let (_directory, mut editor) = bench();
    set_level(&mut editor, "button", 42).expect("level is in range");

    let serial = [0, 0xFA, 0, 0, 0, 1];
    editor
        .apply_persisted_serial_updates(&SerialUpdates::from([(id("button"), Some(serial))]))
        .expect("serial number merges");

    editor.undo().expect("undo").expect("one edit");
    assert_eq!(level(&editor, "button"), Some(ParameterValue::Integer(60)));
    assert_eq!(editor.project().devices["button"].serial, Some(serial));
    assert!(!editor.has_unsaved_edits(), "the operation has stored the serial number");

    editor.redo().expect("redo").expect("one edit");
    assert_eq!(level(&editor, "button"), Some(ParameterValue::Integer(42)));
    assert_eq!(editor.project().devices["button"].serial, Some(serial));
}

#[test]
fn a_save_forgets_the_devices_that_are_gone_however_they_went() {
    let (_directory, mut editor) = bench();
    let keys_name_relay = |editor: &ProjectEditor| {
        fs::read_to_string(editor.path().with_file_name("keys.toml")).expect("keys").contains("relay")
    };

    let enter_key = |editor: &mut ProjectEditor| {
        editor
            .persist_key(&EditableKey::DeviceToolKey(id("relay")), "00112233445566778899AABBCCDDEEFF")
            .expect("the key is stored");
        assert!(keys_name_relay(editor));
    };

    enter_key(&mut editor);
    editor.apply_topology(&TopologyAction::RemoveDevice(id("relay"))).expect("relay is deleted");
    assert!(editor.device(&id("relay")).is_none(), "a deleted device is closed");
    assert!(keys_name_relay(&editor), "nothing is lost before the save");
    editor.save(None).expect("project saves");
    assert!(!keys_name_relay(&editor));

    // Saved in between, the device can have a key again by the time it
    // goes for the second time.
    editor.undo().expect("undo").expect("the deletion");
    editor.save(None).expect("project saves");
    enter_key(&mut editor);

    editor.redo().expect("redo").expect("the deletion");
    editor.save(None).expect("project saves");
    assert!(!keys_name_relay(&editor));
}

#[test]
fn a_save_leaves_a_project_edited_outside_alone() {
    let (_directory, mut editor) = bench();
    set_level(&mut editor, "button", 42).expect("level is in range");

    let outside = format!("{PROJECT}# edited outside\n");
    fs::write(editor.path(), &outside).expect("project is written");

    assert!(editor.saved_source_changed());
    editor.save(None).expect_err("the saved project is another one");
    assert_eq!(fs::read_to_string(editor.path()).expect("project reads"), outside);
    assert!(editor.has_unsaved_edits(), "the draft is kept");
}

#[test]
fn a_flag_of_an_object_without_a_link_is_kept() {
    let (_directory, mut editor) = bench();
    let flags = ObjectFlagOverrides { read: Some(true), ..Default::default() };

    editor
        .edit_device(&id("button"), "Changed button", |product| {
            product.set_group_addresses(0, &[]);
            product.set_object_flags(0, flags);
        })
        .expect("the object takes both");

    let object = &editor.project().devices["button"].objects[&0];
    assert!(object.memberships.is_empty());
    assert_eq!(object.flags, flags);
}
