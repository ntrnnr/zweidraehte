//! The whole window without a screen: a project is opened, looked at and left
//! in both themes, and drawn into a picture.

use std::collections::BTreeSet;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::channel;
use std::thread;
use std::time::{Duration, Instant};

use eframe::Storage;
use eframe::egui::accesskit::{Role, Toggled};
use eframe::egui::{self, Key, Modifiers, Theme};
use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT, Queryable};
use tempfile::TempDir;
use zweidraehte_commissioning::ProjectStatusCache;
use zweidraehte_download::access::{MemorySpace, ObjectSelector};
use zweidraehte_download::build::{PlacedRow, PlacedTable, RowContent, TableKind};
use zweidraehte_download::interp::{
    ExecutionError, ExecutionErrorKind, MemoryPlace, PropertyPlace, Rehearsal, RehearsedStep, Service,
};
use zweidraehte_download::{ImageRange, ProcedureStep, ResourceLocation};
use zweidraehte_editor::ProductDocument;
use zweidraehte_editor::document::DeviceSettings;
use zweidraehte_editor::keys::EditableKey;
use zweidraehte_editor::product::{
    DetailField, DownloadPlan, MemoryAnnotation, MemorySegment, PlannedPart, ProcedureRow, ProcedureView,
};
use zweidraehte_editor::status::StatusMessage;
use zweidraehte_ets_files::product::SelectedProduct;
use zweidraehte_ets_files::runtime::model::ParameterValue;
use zweidraehte_ets_files::runtime::parser::parse_application_program;
use zweidraehte_project::{
    CredentialCommitment, DeviceProgrammingRecord, IpAssignment, KeyEpoch, KeyKind, KeyMaterialSource, LoadedPart,
    Medium, NetId, NetSecurityPolicy, ProjectDeviceId, ProjectEvent, ProjectStore,
};
use zweidraehte_proto::address::{GroupAddress, IndividualAddress};

use crate::app::App;
use crate::icons;
use crate::language::{Language, language, set_language, texts};
use crate::secrets::KeyringUse;
use crate::settings::{expert_mode, set_expert_mode};
use crate::theme::{COLOURS, DEFAULT_COLOUR, Palette, install};

mod catalog;
mod certificates;
mod connection;
mod creating;
mod details;
mod exporting;
mod importing;
mod lost_keys;
mod monitor;
mod operations;
mod projects;
mod several;
mod status;

/// Two rooms on one floor, two lines, and nets of which one is secured.
const HOUSE: &str = r#"
group_range 1 "Lights"
group_range 1/0 "Switching"

ga kitchen_light = 1/0/1
net kitchen_light : 1.001 { name "Kitchen light" security authentication_confidentiality }
ga hall_light = 1/0/2
net hall_light : 1.001 { name "Hall light" security automatic }
ga blind = 2/1/10
net blind { name "Blind" security automatic }

space building house {
    name "House"
    space floor ground_floor {
        name "Ground floor"
        space room kitchen { name "Kitchen" }
        space room hall { name "Hall" }
    }
}
"#;

fn device(id: &str, address: &str, body: &str) -> String {
    let package = "a".repeat(64);

    format!(
        "device {id} {{ product package:\"sha256:{package}\" catalog_item \"item\" address {address} \
         data_secure disabled {body} }}\n"
    )
}

/// A project file in a directory of its own.
struct Project {
    _directory: TempDir,
    path: PathBuf,
}

/// The house with its devices, and `more_devices` after them.
fn house(more_devices: usize) -> Project {
    let mut topology = String::from("area 1 house {\nline 1 ground_floor { medium tp1\n");
    topology +=
        &device("kitchen_button", "1.1.10", "name \"Kitchen button\" location kitchen object 0 { on kitchen_light }");
    topology += &device("hall_button", "1.1.9", "name \"Hall button\" location hall object 0 { on hall_light }");
    topology +=
        &device("actuator", "1.1.100", "name \"Actuator\" object 0 { on kitchen_light } object 1 { on hall_light }");
    topology += "}\nline 2 garden { medium tp1\n";

    for number in 0..more_devices {
        topology += &device(&format!("lamp_{number}"), &format!("1.2.{}", number + 1), "");
    }
    topology += "}\n}\n";

    let directory = tempfile::tempdir().expect("a temporary directory can be made");
    let path = directory.path().join("house.knx");
    fs::write(&path, format!("{HOUSE}{topology}")).expect("a new file can be written");

    Project { path: path.canonicalize().expect("the file was just written"), _directory: directory }
}

fn window<'a>(theme: Theme, project: Option<&Project>) -> Harness<'a, App> {
    window_after(theme, project, |_| {})
}

/// A window on `project`, once `prepare` has seen to it.
fn window_after<'a>(theme: Theme, project: Option<&Project>, prepare: impl FnOnce(&mut App)) -> Harness<'a, App> {
    // The harness makes the context, so the window is set up in its first
    // frame, as it is by the launcher.
    let context = egui::Context::default();
    let mut app = App::new(&context, None, Language::English);
    if let Some(project) = project {
        // Only there where a test has written it.
        app.look_up_names_in(vec![project.path.with_file_name("types.xml")]);
        app.open(&project.path);
        assert_eq!(app.problem(), None);
    }
    prepare(&mut app);

    let mut harness = Harness::builder()
        .with_size([1440.0, 900.0])
        .with_theme(theme)
        // Frames as long as on a screen, so two clicks are a double click.
        .with_step_dt(1.0 / 60.0)
        .with_max_steps(120)
        .with_context_setup(|context| install(context, DEFAULT_COLOUR))
        .build_ui_state(|ui: &mut egui::Ui, app: &mut App| app.show(ui), app);
    harness.run();

    harness
}

/// A dimmer with two pages. The second one, and the second object, are there
/// while the first page says so.
const DIMMER: &str = r#"<KNX CreatedBy="zweidraehte" ToolVersion="0.1.0" xmlns="http://knx.org/xml/project/20">
  <ManufacturerData><Manufacturer RefId="M-00FA"><ApplicationPrograms>
    <ApplicationProgram Id="M-00FA_A-1" ApplicationNumber="1" ApplicationVersion="1" ProgramType="ApplicationProgram" MaskVersion="MV-0705" Name="Dimmer" LoadProcedureStyle="ProductProcedure" PeiType="0" DefaultLanguage="en-US" DynamicTableManagement="false" Linkable="false" IsSecureEnabled="true">
      <Static>
        <ParameterTypes>
          <ParameterType Id="M-00FA_A-1_PT-N" Name="N"><TypeNumber SizeInBit="8" Type="unsignedInt" minInclusive="0" maxInclusive="100"/></ParameterType>
          <ParameterType Id="M-00FA_A-1_PT-T" Name="T"><TypeText SizeInBit="80"/></ParameterType>
          <ParameterType Id="M-00FA_A-1_PT-B" Name="B"><TypeRestriction Base="Value" SizeInBit="8">
            <Enumeration Id="M-00FA_A-1_PT-B_EN-0" Text="Absent" Value="0"/><Enumeration Id="M-00FA_A-1_PT-B_EN-1" Text="Present" Value="1"/>
          </TypeRestriction></ParameterType>
          <ParameterType Id="M-00FA_A-1_PT-C" Name="C"><TypeRestriction Base="Value" SizeInBit="8">
            <Enumeration Id="M-00FA_A-1_PT-C_EN-0" Text="Linear" Value="0"/><Enumeration Id="M-00FA_A-1_PT-C_EN-1" Text="Square" Value="1"/><Enumeration Id="M-00FA_A-1_PT-C_EN-2" Text="Cubic" Value="2"/>
          </TypeRestriction></ParameterType>
        </ParameterTypes>
        <Parameters>
          <Parameter Id="M-00FA_A-1_P-1" Name="Level" ParameterType="M-00FA_A-1_PT-N" Text="Level" SuffixText="%" Value="60"/>
          <Parameter Id="M-00FA_A-1_P-2" Name="Label" ParameterType="M-00FA_A-1_PT-T" Text="Label" Value="lamp"/>
          <Parameter Id="M-00FA_A-1_P-3" Name="Second" ParameterType="M-00FA_A-1_PT-B" Text="Second channel" Value="0"/>
          <Parameter Id="M-00FA_A-1_P-4" Name="Curve" ParameterType="M-00FA_A-1_PT-C" Text="Curve" Value="0"/>
        </Parameters>
        <ParameterRefs>
          <ParameterRef Id="M-00FA_A-1_P-1_R-1" RefId="M-00FA_A-1_P-1"/>
          <ParameterRef Id="M-00FA_A-1_P-2_R-2" RefId="M-00FA_A-1_P-2"/>
          <ParameterRef Id="M-00FA_A-1_P-3_R-3" RefId="M-00FA_A-1_P-3"/>
          <ParameterRef Id="M-00FA_A-1_P-4_R-4" RefId="M-00FA_A-1_P-4"/>
        </ParameterRefs>
        <ComObjectTable>
          <ComObject Id="M-00FA_A-1_O-0" Name="A" Text="Channel A" Number="0" FunctionText="Switch" ObjectSize="1 Bit" CommunicationFlag="Enabled" TransmitFlag="Disabled" ReadFlag="Disabled" WriteFlag="Enabled" UpdateFlag="Disabled" ReadOnInitFlag="Disabled"/>
          <ComObject Id="M-00FA_A-1_O-1" Name="B" Text="Channel B" Number="1" FunctionText="Switch" ObjectSize="1 Bit" CommunicationFlag="Enabled" TransmitFlag="Disabled" ReadFlag="Disabled" WriteFlag="Enabled" UpdateFlag="Disabled" ReadOnInitFlag="Disabled"/>
        </ComObjectTable>
        <ComObjectRefs>
          <ComObjectRef Id="M-00FA_A-1_O-0_R-1" RefId="M-00FA_A-1_O-0" DatapointType="DPST-1-1"/>
          <ComObjectRef Id="M-00FA_A-1_O-1_R-2" RefId="M-00FA_A-1_O-1" DatapointType="DPST-1-1"/>
        </ComObjectRefs>
      </Static>
      <Dynamic>
        <Channel Id="M-00FA_A-1_CH-1" Name="Channels" Text="Channels" Number="1">
          <ParameterBlock Id="M-00FA_A-1_PB-1" Text="First">
            <ParameterRefRef RefId="M-00FA_A-1_P-1_R-1"/>
            <ParameterRefRef RefId="M-00FA_A-1_P-2_R-2"/>
            <ParameterRefRef RefId="M-00FA_A-1_P-3_R-3"/>
            <ComObjectRefRef RefId="M-00FA_A-1_O-0_R-1"/>
          </ParameterBlock>
          <choose ParamRefId="M-00FA_A-1_P-3_R-3">
            <when test="1"><ParameterBlock Id="M-00FA_A-1_PB-2" Text="Second">
              <ParameterRefRef RefId="M-00FA_A-1_P-4_R-4"/>
              <ComObjectRefRef RefId="M-00FA_A-1_O-1_R-2"/>
            </ParameterBlock></when>
          </choose>
        </Channel>
      </Dynamic>
    </ApplicationProgram>
  </ApplicationPrograms></Manufacturer></ManufacturerData>
</KNX>"#;

/// Open the actuator of the house as the dimmer, without a package on disk.
fn open_dimmer(app: &mut App) {
    open_product(app, DIMMER);
}

/// The same as another product.
fn open_product(app: &mut App, product: &str) {
    open_product_with(app, product, r#"<KNX xmlns="http://knx.org/xml/project/20"><MasterData Version="1"/></KNX>"#);
}

/// The same with the Master Data that it comes with.
fn open_product_with(app: &mut App, product: &str, master: &str) {
    let editor = app.editor_mut();
    let id = ProjectDeviceId::new("actuator").expect("literal is an identifier");
    let settings = DeviceSettings::from_project(editor.project(), &editor.project().devices[&id]);

    let selected = SelectedProduct::from_document(parse_application_program(product).expect("product"), None, None)
        .expect("fixture selection")
        .bind_master_data(Arc::new(master.parse().expect("fixture Master Data")))
        .expect("fixture Master Data binds");
    let product = ProductDocument::new(selected, None).prepare(settings, None, None).expect("product prepares");

    editor.open_device(&id, product).expect("device opens");
}

/// A window that shows the dimmer, with its group objects in front.
fn dimmer<'a>(project: &Project) -> Harness<'a, App> {
    let mut harness = window_after(Theme::Light, Some(project), open_dimmer);
    double_click_row(&mut harness, "1.1.100 Actuator");
    harness.run();

    harness
}

/// The same with its parameters in front.
fn dimmer_parameters<'a>(project: &Project) -> Harness<'a, App> {
    let mut harness = dimmer(project);
    harness.get_by_role_and_label(Role::Tab, "Parameters").click();
    harness.run();

    harness
}

/// How many rows of a table are drawn, over all panes.
fn drawn_rows(harness: &Harness<'_, App>) -> usize {
    harness.query_all_by_role(Role::Row).count()
}

#[test]
fn a_project_opens_in_both_themes() {
    let project = house(0);

    for theme in [Theme::Light, Theme::Dark] {
        let harness = window(theme, Some(&project));

        assert_eq!(harness.ctx.theme(), theme);
        harness.get_by_role_and_label(Role::Tab, "house");
        harness.get_by_role_and_label(Role::TreeItem, "Ground floor");

        // Three devices in the upper pane and three nets in the lower one.
        assert_eq!(drawn_rows(&harness), 6, "{theme:?}");
    }
}

#[test]
fn the_tree_chooses_what_the_table_lists_and_back_returns() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));

    harness.get_by_role_and_label(Role::TreeItem, "Not assigned to a room").click();
    harness.run();
    harness.get_by_role_and_label(Role::Row, "1.1.100 Actuator");
    assert_eq!(drawn_rows(&harness), 4);

    harness.key_press_modifiers(Modifiers::ALT, Key::ArrowLeft);
    harness.run();
    assert_eq!(drawn_rows(&harness), 6);

    harness.get_by_role_and_label(Role::Button, "Forward").click();
    harness.run();
    assert_eq!(drawn_rows(&harness), 4);
}

/// Clicks near the start of a row. The middle of a wide one can be scrolled
/// out of its pane, below something else.
fn double_click_row(harness: &mut Harness<'_, App>, label: &str) {
    // A click just before would make three of the two.
    harness.run_steps(40);
    let start = harness.get_by_role_and_label(Role::Row, label).rect().left_center() + egui::vec2(100.0, 0.0);

    for _ in 0..2 {
        harness.drag_at(start);
        harness.drop_at(start);
    }
}

/// A net opened from a device shows up in the pane for group addresses, and
/// leaves the device where it is.
#[test]
fn opening_a_row_goes_to_the_pane_that_has_it() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));

    double_click_row(&mut harness, "1.1.100 Actuator");
    // Long enough for the next clicks not to count as the third and fourth.
    harness.run_steps(60);

    double_click_row(&mut harness, "1 Hall light 1/0/2");
    harness.run();

    let selected: Vec<String> = harness
        .query_all_by_role(Role::TreeItem)
        .filter(|node| node.accesskit_node().toggled() == Some(Toggled::True))
        .filter_map(|node| node.accesskit_node().label())
        .collect();
    assert_eq!(selected, ["1.1.100 Actuator", "1/0/2 Hall light"]);
}

#[test]
fn a_line_full_of_devices_draws_only_those_in_sight() {
    let project = house(250);
    let harness = window(Theme::Light, Some(&project));

    let rows = drawn_rows(&harness);
    assert!((10..40).contains(&rows), "{rows} rows drawn of 256");
}

#[test]
fn the_other_theme_can_be_chosen_by_hand() {
    let mut harness = window(Theme::Light, None);

    harness.get_by_role_and_label(Role::Tab, "Settings").click();
    harness.run();
    harness.get_by_label_contains("Dark").click();
    harness.run();

    assert_eq!(harness.ctx.theme(), Theme::Dark);
}

/// The keys are those of egui, which could change or drop them.
#[test]
fn everything_can_be_zoomed_by_keys_and_in_the_settings() {
    let mut harness = window(Theme::Light, None);
    open_settings(&mut harness);
    assert!(harness.query_by_label_contains("Reset zoom").is_none());

    for (key, zoom) in [(Key::Plus, "110 %"), (Key::Plus, "120 %"), (Key::Minus, "110 %"), (Key::Num0, "100 %")] {
        harness.key_press_modifiers(Modifiers::COMMAND, key);
        harness.run();
        harness.get_by_label(zoom);
    }

    for (button, zoom) in [("Zoom out", 0.9), ("Reset zoom", 1.0), ("Zoom in", 1.1)] {
        harness.get_by_label_contains(button).click();
        harness.run();
        assert_eq!(harness.ctx.zoom_factor(), zoom, "{button}");
    }

    // It is kept with the other options of egui, as the theme is.
    let options = harness.ctx.options(Clone::clone);
    let mut storage = Memory::default();
    eframe::set_value(&mut storage, "options", &options);
    let restored: egui::Options = eframe::get_value(&storage, "options").expect("they can be read again");
    assert_eq!(restored.zoom_factor, 1.1);
}

#[test]
fn a_file_that_is_no_project_is_reported_and_opens_no_tab() {
    let directory = tempfile::tempdir().expect("a temporary directory can be made");
    let path = directory.path().join("notes.knx");
    fs::write(&path, "buy milk").expect("a new file can be written");

    let mut harness = window(Theme::Light, None);
    harness.state_mut().open(&path);
    harness.run();

    harness.get_by_label_contains("could not be opened");
    assert!(harness.query_by_role_and_label(Role::Tab, "notes").is_none());
}

#[test]
fn closing_a_project_leads_home_where_it_can_be_opened_again() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));

    harness.get_by_role_and_label(Role::Button, "Close house").click();
    harness.run();
    assert!(harness.query_by_role_and_label(Role::Tab, "house").is_none());

    harness.get_by_role_and_label(Role::Button, "Open house").click();
    harness.run();
    harness.get_by_role_and_label(Role::Tab, "house");
}

/// Every pane has a menu for its view.
fn open_panes(harness: &Harness<'_, App>) -> usize {
    harness.query_all_by_label_contains("View: ").count()
}

#[test]
fn panes_split_again_and_again_and_close() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));
    assert_eq!(open_panes(&harness), 2);

    // The upper pane is split twice: to the right, and the new one below.
    for name in ["Split pane to the right", "Split pane below"] {
        let button =
            harness.get_all_by_role_and_label(Role::Button, name).nth(if name.ends_with("below") { 1 } else { 0 });
        button.expect("every pane has the button").click();
        harness.run();
    }
    assert_eq!(open_panes(&harness), 4);

    // Each split brought a view that was missing.
    for view in ["Buildings", "Group addresses", "Topology", "Trades"] {
        harness.get_by_role_and_label(Role::Button, &format!("View: {view}"));
    }

    // The other views come with the next splits. With every view on screen, the
    // one after that shows the same place twice.
    harness.set_size(egui::vec2(1920.0, 1200.0));
    harness.run();
    for count in 5..=7 {
        let buttons: Vec<_> = harness.get_all_by_label_contains("Split pane ").collect();
        let has_room = |button: &&egui_kittest::Node<'_>| !button.accesskit_node().is_disabled();
        buttons.iter().find(has_room).expect("one of them is large enough").click();
        drop(buttons);
        harness.run();
        assert_eq!(open_panes(&harness), count);
        let views: HashSet<_> =
            harness.query_all_by_label_contains("View: ").filter_map(|view| view.accesskit_node().label()).collect();
        assert_eq!(views.len(), count.min(6));
    }

    harness.get_all_by_role_and_label(Role::Button, "Close pane").next().expect("there are seven").click();
    harness.run();
    assert_eq!(open_panes(&harness), 6);

    harness.get_by_label_contains("Split view").click();
    harness.run();
    harness.get_by_label_contains("Keep only this pane").click();
    harness.run();
    assert_eq!(open_panes(&harness), 1);
    assert!(harness.query_by_role_and_label(Role::Button, "Close pane").is_none(), "the last pane stays");
}

/// What the program keeps between runs.
#[derive(Default)]
struct Memory(HashMap<String, String>);

impl Storage for Memory {
    fn get_string(&self, key: &str) -> Option<String> {
        self.0.get(key).cloned()
    }

    fn set_string(&mut self, key: &str, value: String) {
        self.0.insert(key.into(), value);
    }

    fn remove_string(&mut self, key: &str) {
        self.0.remove(key);
    }

    fn flush(&mut self) {}
}

#[test]
fn a_chosen_colour_changes_both_themes_and_is_kept() {
    let mut harness = window(Theme::Light, None);
    harness.get_by_role_and_label(Role::Tab, "Settings").click();
    harness.run();
    harness.get_by_role_and_label(Role::RadioButton, "Violet").click();
    harness.run();

    let violet = COLOURS[3];
    for theme in [Theme::Light, Theme::Dark] {
        let accent = harness.ctx.style_of(theme).visuals.hyperlink_color;
        assert_eq!(accent, Palette::new(theme, violet).accent, "{theme:?}");
    }

    let mut storage = Memory::default();
    harness.state().save(&mut storage);

    let context = egui::Context::default();
    App::new(&context, Some(&storage), Language::English);
    assert_eq!(
        context.style_of(Theme::Dark).visuals.hyperlink_color,
        Palette::new(Theme::Dark, violet).accent,
        "the next start has it again"
    );
}

fn has_tree_item(harness: &Harness<'_, App>, label: &str) -> bool {
    harness.query_by_role_and_label(Role::TreeItem, label).is_some()
}

#[test]
fn everything_in_a_view_is_under_its_root_and_the_search_folders_are_beside_it() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));

    harness.get_by_role_and_label(Role::TreeItem, "house").click();
    harness.run();
    harness.key_press(Key::ArrowLeft);
    harness.run();
    assert!(!has_tree_item(&harness, "House"));
    assert!(has_tree_item(&harness, "Not assigned to a room"));

    harness.get_by_role_and_label(Role::TreeItem, "Group addresses").click();
    harness.run();
    harness.key_press(Key::ArrowLeft);
    harness.run();
    assert!(!has_tree_item(&harness, "1 Lights"));

    harness.get_by_role_and_label(Role::TreeItem, "Not linked").click();
    harness.run();
    harness.get_by_role_and_label(Role::Row, "2/1/10 Blind 0");
}

/// Type `text` into the property `label`, in place of what is there.
fn type_property(harness: &mut Harness<'_, App>, label: &str, text: &str) {
    harness.get_by_role_and_label(Role::TextInput, label).focus();
    harness.run();
    harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
    harness.get_by_role_and_label(Role::TextInput, label).type_text(text);
    harness.run();
}

#[test]
fn a_property_becomes_an_edit_that_can_be_undone_and_saved() {
    let project = house(0);

    // The devices do not use Data Secure, and a net that asks for it could
    // not be saved.
    let source = fs::read_to_string(&project.path).expect("the project is there");
    let source = source.replace("security authentication_confidentiality", "security automatic");
    fs::write(&project.path, source).expect("the project can be written");
    let mut harness = window(Theme::Light, Some(&project));

    harness.get_by_role_and_label(Role::TreeItem, "Ground floor").click();
    harness.run();
    type_property(&mut harness, "Name", "Basement");
    harness.key_press(Key::Enter);
    harness.run();
    assert!(has_tree_item(&harness, "Basement"));

    harness.key_press_modifiers(Modifiers::COMMAND, Key::Z);
    harness.run();
    assert!(has_tree_item(&harness, "Ground floor"));

    harness.key_press_modifiers(Modifiers::COMMAND | Modifiers::SHIFT, Key::Z);
    harness.run();
    assert!(has_tree_item(&harness, "Basement"));

    assert!(!fs::read_to_string(&project.path).expect("the project is there").contains("Basement"));
    harness.key_press_modifiers(Modifiers::COMMAND, Key::S);
    harness.run();
    assert!(fs::read_to_string(&project.path).expect("the project is there").contains("Basement"));
}

/// The house without the net that no device can secure, which would stand
/// in the way of saving it.
fn plain_house() -> Project {
    let project = house(0);
    let source = fs::read_to_string(&project.path).expect("the project is there");
    let source = source.replace("security authentication_confidentiality", "security automatic");
    fs::write(&project.path, source).expect("the project can be written");

    project
}

/// A house with a secured group address that both of its devices can use,
/// and no `keys.toml`.
fn secured_house() -> Project {
    let project = house(0);
    let source = fs::read_to_string(&project.path).expect("the project is there");
    fs::write(&project.path, source.replace("data_secure disabled", "data_secure enabled"))
        .expect("the project can be written");

    project
}

fn select(harness: &mut Harness<'_, App>, label: &str) {
    harness.get_by_role_and_label(Role::TreeItem, label).click();
    harness.run();
}

fn press(harness: &mut Harness<'_, App>, button: &str) {
    harness.get_by_role_and_label(Role::Button, button).click();
    harness.run();
}

/// Give the thing in the dialog its name, which has the focus.
fn name_it(harness: &mut Harness<'_, App>, name: &str) {
    harness.event(egui::Event::Text(name.into()));
    harness.run();
}

fn is_selected(harness: &Harness<'_, App>, label: &str) -> bool {
    let item = harness.get_by_role_and_label(Role::TreeItem, label);

    item.accesskit_node().toggled() == Some(Toggled::True)
}

fn show_topology(harness: &mut Harness<'_, App>) {
    press(harness, "View: Buildings");
    harness.get_all_by_label_contains("Topology").last().expect("the menu is open").click();
    harness.run();
}

fn source_of(harness: &mut Harness<'_, App>) -> String {
    harness.state_mut().editor_mut().project().source().to_owned()
}

#[test]
fn what_is_added_goes_where_it_belongs_and_is_shown() {
    let project = plain_house();
    let mut harness = window(Theme::Light, Some(&project));

    // The dialog is ready for the name, and Enter adds.
    select(&mut harness, "Ground floor");
    // A device could go there as well, so the button has a menu.
    press(&mut harness, "Add");
    press(&mut harness, "Add rooms or other building parts");
    name_it(&mut harness, "Küche 2");
    harness.key_press(Key::Enter);
    harness.run();
    assert!(is_selected(&harness, "Küche 2"));
    assert!(source_of(&mut harness).contains("space room kueche_2 {\n            name \"Küche 2\""));

    // Beside a group address goes the next one.
    select(&mut harness, "1/0 Switching");
    press(&mut harness, "Add group addresses");
    name_it(&mut harness, "Porch");
    press(&mut harness, "Insert row");
    name_it(&mut harness, "Attic");
    harness.get_by_label("1/0/4 Attic");
    press(&mut harness, "Add");
    assert!(is_selected(&harness, "1/0/3 Porch"), "the first of them");
    assert!(has_tree_item(&harness, "1/0/4 Attic"));

    show_topology(&mut harness);
    select(&mut harness, "1 house");
    press(&mut harness, "Add lines");
    name_it(&mut harness, "Upstairs");
    press(&mut harness, "Add");
    assert!(is_selected(&harness, "1.3 Upstairs"));

    // Each is one step to undo, with the focus still in the tree.
    for label in ["1.3 Upstairs", "1/0/4 Attic", "Küche 2"] {
        assert!(source_of(&mut harness).contains(label.rsplit(' ').next().expect("a label has words")));
        harness.key_press_modifiers(Modifiers::COMMAND, Key::Z);
        harness.run();
    }
    assert!(!source_of(&mut harness).contains("kueche"));
    assert!(!source_of(&mut harness).contains("Porch"));
}

#[test]
fn what_cannot_be_added_stays_in_the_dialog_with_a_reason() {
    let project = plain_house();
    let mut harness = window(Theme::Light, Some(&project));

    select(&mut harness, "Group addresses");
    press(&mut harness, "Add main groups");
    harness.get_by_role_and_label(Role::TextInput, "Start at").focus();
    harness.run();
    harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
    name_it(&mut harness, "1");
    harness.get_by_label("1 already exists");
    assert!(harness.get_by_role_and_label(Role::Button, "Add").accesskit_node().is_disabled());

    harness.get_all_by_role_and_label(Role::TextInput, "Name").last().expect("the dialog has one").focus();
    harness.run();
    name_it(&mut harness, "Lamps");
    assert!(harness.get_by_role_and_label(Role::Button, "Add").accesskit_node().is_disabled());
    harness.get_by_label("1 already exists");

    harness.key_press(Key::Escape);
    harness.run();
    harness.key_press(Key::Escape);
    harness.run();
    assert!(harness.query_by_label("1 already exists").is_none());
    assert!(source_of(&mut harness).contains("group_range 1 \"Lights\""));
}

#[test]
fn several_group_addresses_are_numbered_from_a_start() {
    let project = plain_house();
    let mut harness = window(Theme::Light, Some(&project));

    select(&mut harness, "1/0 Switching");
    press(&mut harness, "Add group addresses");
    name_it(&mut harness, "Lamp 08");
    harness.get_by_role_and_label(Role::SpinButton, "Count").focus();
    harness.run();
    harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
    harness.event(egui::Event::Text("3".into()));
    harness.run();
    harness.get_by_role_and_label(Role::TextInput, "Start at").focus();
    harness.run();
    harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
    harness.event(egui::Event::Text("20".into()));
    harness.run();

    harness.get_by_label("To be added (3)");
    harness.get_by_label("1/0/22 Lamp 10");
    press(&mut harness, "Add");
    for label in ["1/0/20 Lamp 08", "1/0/21 Lamp 09", "1/0/22 Lamp 10"] {
        assert!(has_tree_item(&harness, label), "{label}");
    }

    harness.key_press_modifiers(Modifiers::COMMAND, Key::Z);
    harness.run();
    assert!(!source_of(&mut harness).contains("Lamp"));
}

/// Lines on the air each have a domain of their own.
#[test]
fn several_lines_are_added_at_once() {
    let project = plain_house();
    let mut harness = window(Theme::Light, Some(&project));

    show_topology(&mut harness);
    select(&mut harness, "1 house");
    press(&mut harness, "Add lines");
    harness.get_by_role_and_label(Role::ComboBox, "Medium").click();
    harness.run();
    harness.get_by_role_and_label(Role::Button, "RF").click();
    harness.run();
    harness.get_all_by_role_and_label(Role::TextInput, "Name").last().expect("the dialog has one").focus();
    harness.run();
    name_it(&mut harness, "Garden");
    press(&mut harness, "Insert row");
    name_it(&mut harness, "Shed");
    press(&mut harness, "Add");

    let project = harness.state_mut().editor_mut().project();
    let domains: BTreeSet<_> = project.topology_tree()[0].lines.iter().filter_map(|line| line.domain).collect();
    assert_eq!(domains.len(), 2);
}

#[test]
fn a_group_is_deleted_from_its_menu_with_its_addresses_and_links() {
    let project = plain_house();
    let mut harness = window(Theme::Light, Some(&project));

    select(&mut harness, "1/0 Switching");
    harness.get_by_role_and_label(Role::TreeItem, "1 Lights").click_secondary();
    harness.run();
    harness.get_all_by_label_contains("Delete").last().expect("the menu is open").click();
    harness.run();

    // Said once as a message, and once by the button that takes it back.
    assert_eq!(harness.query_all_by_label_contains("Deleted 1 Lights and 4 links").count(), 2);
    assert!(!has_tree_item(&harness, "1/0 Switching"));
    assert!(is_selected(&harness, "Group addresses"), "the pane goes to what is left above");
    assert!(!source_of(&mut harness).contains("hall_light"));

    // What is gone is no place to go back to.
    harness.key_press_modifiers(Modifiers::ALT, Key::ArrowLeft);
    harness.run();
    assert!(!source_of(&mut harness).contains("hall_light"));

    harness.key_press_modifiers(Modifiers::COMMAND, Key::Z);
    harness.run();
    assert!(has_tree_item(&harness, "1 Lights"));
}

#[test]
fn a_device_is_deleted_only_after_a_question_and_never_along_with_a_line() {
    let project = plain_house();
    let mut harness = window(Theme::Light, Some(&project));
    show_topology(&mut harness);

    select(&mut harness, "1.1 ground_floor");
    harness.key_press(Key::Delete);
    harness.run();
    harness.get_by_label_contains("Devices are still assigned here");

    // The middle of the row is behind the properties.
    let row = harness.get_by_role_and_label(Role::Row, "1.1.10 Kitchen button Kitchen").rect();
    let at = row.left_center() + egui::vec2(100.0, 0.0);
    harness.drag_at(at);
    harness.drop_at(at);
    harness.run();
    harness.key_press(Key::Delete);
    harness.run();
    harness.get_by_label_contains("Delete 1.1.10 Kitchen button?");
    press(&mut harness, "Cancel");
    assert!(source_of(&mut harness).contains("kitchen_button"));

    harness.key_press(Key::Delete);
    harness.run();
    harness.get_all_by_role_and_label(Role::Button, "Delete").last().expect("the dialog has one").click();
    harness.run();
    assert!(!source_of(&mut harness).contains("kitchen_button"));

    // The line with nothing on it goes at once.
    select(&mut harness, "1.2 garden");
    press(&mut harness, "Delete");
    assert!(!source_of(&mut harness).contains("garden"));
}

#[test]
fn a_text_still_being_typed_goes_to_the_item_it_was_typed_for() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));

    harness.get_by_role_and_label(Role::TreeItem, "Ground floor").click();
    harness.run();
    type_property(&mut harness, "Name", "Basement");
    harness.get_by_role_and_label(Role::TreeItem, "House").click();
    harness.run();

    assert!(has_tree_item(&harness, "Basement"));
    assert!(has_tree_item(&harness, "House"));
}

#[test]
fn a_wrong_address_is_refused_with_a_reason() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));

    harness.get_by_role_and_label(Role::TreeItem, "Not linked").click();
    harness.run();
    harness.get_by_role_and_label(Role::Row, "2/1/10 Blind 0").click();
    harness.run();
    type_property(&mut harness, "Address", "99/1/1");
    harness.key_press(Key::Enter);
    harness.run();

    harness.get_by_label_contains("“99/1/1” is not a valid group address");
    harness.get_by_role_and_label(Role::Row, "2/1/10 Blind 0");
}

#[test]
fn a_project_with_unsaved_edits_asks_before_it_closes() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));

    harness.get_by_role_and_label(Role::TreeItem, "Ground floor").click();
    harness.run();
    type_property(&mut harness, "Name", "Basement");

    harness.get_by_label_contains("Close house").click();
    harness.run();
    harness.get_by_label("Cancel").click();
    harness.run();
    assert!(has_tree_item(&harness, "House"), "the project is still open");

    harness.get_by_label_contains("Close house").click();
    harness.run();
    harness.get_by_label("Do not save").click();
    harness.run();
    assert!(!has_tree_item(&harness, "House"));
    assert!(!fs::read_to_string(&project.path).expect("the project is there").contains("Basement"));
}

#[test]
fn the_properties_leave_a_rail_that_leads_back_to_a_section() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));

    harness.get_by_label("Hide the properties").click();
    harness.run();
    assert!(harness.query_by_role_and_label(Role::Tab, "Comment").is_none());

    harness.get_by_role_and_label(Role::Button, "Comment").click();
    harness.run();
    let comment = harness.get_by_role_and_label(Role::Tab, "Comment");
    assert_eq!(comment.accesskit_node().toggled(), Some(Toggled::True));

    harness.get_by_label("Hide the properties").click();
    harness.run();
    harness.get_by_label("Show the properties").click();
    harness.run();
    harness.get_by_role_and_label(Role::Tab, "Comment");
}

#[test]
fn the_language_changes_at_once_and_is_kept() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));

    open_settings(&mut harness);
    harness.get_by_label("Deutsch").click();
    harness.run();
    harness.get_by_role_and_label(Role::Tab, "Einstellungen");

    // What the panes show was made before.
    harness.get_by_role_and_label(Role::Tab, "house").click();
    harness.run();
    assert!(has_tree_item(&harness, "Keinem Raum zugewiesen"));
    harness.get_by_role_and_label(Role::Tab, "Geräte");

    let mut storage = Memory::default();
    harness.state().save(&mut storage);
    set_language(Language::English);
    App::new(&egui::Context::default(), Some(&storage), Language::English);
    assert_eq!(language(), Language::German, "the next start has it again");
}

/// The properties beside a project have a tab of this name as well.
fn open_settings(harness: &mut Harness<'_, App>) {
    harness.get_all_by_role_and_label(Role::Tab, "Settings").next().expect("the title bar is drawn first").click();
    harness.run();
}

/// The second object is linked and switched off. It stays in sight, since its
/// link keeps the device from being programmed.
#[test]
fn the_objects_of_a_device_are_listed_as_its_product_names_them() {
    let project = plain_house();
    let mut harness = dimmer(&project);

    harness.get_by_label("0 Channel A Switch Kitchen light 1/0/1 1 Bit 1.001 Low");
    harness.get_by_label("1 Disabled by the parameters Hall light 1/0/2");

    harness.get_by_label("0 Channel A Switch Kitchen light 1/0/1 1 Bit 1.001 Low").click();
    harness.run();
    harness.get_by_role_and_label(Role::CheckBox, "Read").click();
    harness.run();
    let read = harness.get_by_role_and_label(Role::CheckBox, "Read");
    assert_eq!(read.accesskit_node().toggled(), Some(Toggled::True));

    type_property(&mut harness, "Group addresses", "1/0/2, 1/0/1");
    harness.key_press(Key::Enter);
    harness.run();
    harness.get_by_label("0 Channel A Switch Hall light, Kitchen light 1/0/2, 1/0/1 1 Bit 1.001 Low");

    type_property(&mut harness, "Group addresses", "1/0/2, 1,0/1");
    harness.key_press(Key::Enter);
    harness.run();
    harness.get_by_label_contains("“1” is not a valid group address");
    harness.get_by_label("0 Channel A Switch Hall light, Kitchen light 1/0/2, 1/0/1 1 Bit 1.001 Low");
}

#[test]
fn a_parameter_brings_its_page_and_its_object() {
    let project = house(0);
    let mut harness = dimmer_parameters(&project);
    assert!(!has_tree_item(&harness, "Second"));

    harness.get_by_role_and_label(Role::RadioButton, "Present").click();
    harness.run();
    harness.get_by_role_and_label(Role::TreeItem, "Second").click();
    harness.run();

    harness.get_by_role_and_label(Role::ComboBox, "Curve").click();
    harness.run();
    harness.get_by_label("Cubic").click();
    harness.run();
    harness.get_by_role_and_label(Role::ComboBox, "Curve");
    assert_eq!(parameter(&mut harness, "M-00FA_A-1_P-4_R-4"), Some(ParameterValue::Integer(2)));

    harness.get_by_role_and_label(Role::Tab, "Group objects").click();
    harness.run();
    harness.get_by_label("1 Channel B Switch Hall light 1/0/2 1 Bit 1.001 Low");

    // Without its page, the first one is shown again.
    for _ in 0..2 {
        harness.key_press_modifiers(Modifiers::COMMAND, Key::Z);
        harness.run();
    }
    harness.get_by_role_and_label(Role::Tab, "Parameters").click();
    harness.run();
    assert!(!has_tree_item(&harness, "Second"));
    harness.get_by_role_and_label(Role::TextInput, "Level");
}

fn parameter(harness: &mut Harness<'_, App>, id: &str) -> Option<ParameterValue> {
    let device = ProjectDeviceId::new("actuator").expect("literal is an identifier");
    let product = harness.state_mut().editor_mut().device(&device).expect("the dimmer is open");

    product.view().device.get_parameter_value(id).cloned()
}

#[test]
fn a_typed_parameter_is_checked_and_can_be_reset() {
    const LEVEL: &str = "M-00FA_A-1_P-1_R-1";
    let project = house(0);
    let mut harness = dimmer_parameters(&project);

    type_property(&mut harness, "Level", "101");
    assert_eq!(parameter(&mut harness, LEVEL), Some(ParameterValue::Integer(60)), "it is still being typed");
    harness.key_press(Key::Enter);
    harness.run();
    harness.get_by_label("Level: From 0 to 100");
    assert_eq!(parameter(&mut harness, LEVEL), Some(ParameterValue::Integer(60)));

    // Leaving the page enters what is typed.
    type_property(&mut harness, "Level", "42");
    harness.get_by_role_and_label(Role::TreeItem, "House").click();
    harness.run();
    assert_eq!(parameter(&mut harness, LEVEL), Some(ParameterValue::Integer(42)));

    let mut harness = dimmer_parameters(&project);
    type_property(&mut harness, "Level", "42");
    harness.key_press(Key::Escape);
    harness.run();
    assert_eq!(parameter(&mut harness, LEVEL), Some(ParameterValue::Integer(60)));

    type_property(&mut harness, "Level", "42");
    harness.key_press(Key::Enter);
    harness.run();
    // On the field itself, which would keep a click to itself.
    harness.get_by_role_and_label(Role::TextInput, "Level").click_secondary();
    harness.run();
    harness.get_by_label("Reset to the default: 60 %").click();
    harness.run();
    assert_eq!(parameter(&mut harness, LEVEL), Some(ParameterValue::Integer(60)));
}

/// Set the level and bring in the second page, and change its curve as well.
fn change_both_pages(harness: &mut Harness<'_, App>) {
    type_property(harness, "Level", "42");
    harness.key_press(Key::Enter);
    harness.run();
    harness.get_by_role_and_label(Role::RadioButton, "Present").click();
    harness.run();
    harness.get_by_role_and_label(Role::TreeItem, "Second").click();
    harness.run();
    harness.get_by_role_and_label(Role::ComboBox, "Curve").click();
    harness.run();
    harness.get_by_label("Cubic").click();
    harness.run();
}

const LEVEL_AND_CURVE: [&str; 2] = ["M-00FA_A-1_P-1_R-1", "M-00FA_A-1_P-4_R-4"];

#[test]
fn a_page_or_the_whole_device_is_reset_in_one_step() {
    let project = house(0);
    let mut harness = dimmer_parameters(&project);
    change_both_pages(&mut harness);
    let values = |harness: &mut Harness<'_, App>| LEVEL_AND_CURVE.map(|id| parameter(harness, id));
    let [level, curve] = [42, 2].map(|value| Some(ParameterValue::Integer(value)));
    let default = Some(ParameterValue::Integer(60));

    harness.get_by_role_and_label(Role::TreeItem, "Second").click_secondary();
    harness.run();
    harness.get_by_label("Reset this page (1)").click();
    harness.run();
    assert_eq!(values(&mut harness), [level.clone(), Some(ParameterValue::Integer(0))]);
    harness.key_press_modifiers(Modifiers::COMMAND, Key::Z);
    harness.run();
    assert_eq!(values(&mut harness), [level.clone(), curve.clone()]);

    harness.get_by_role_and_label(Role::Button, "Reset to default").click();
    harness.run();
    harness.get_by_label("Reset all parameters (3)").click();
    harness.run();
    assert_eq!(parameter(&mut harness, LEVEL_AND_CURVE[0]), default);
    assert!(!has_tree_item(&harness, "Second"));

    harness.key_press_modifiers(Modifiers::COMMAND, Key::Z);
    harness.run();
    assert_eq!(values(&mut harness), [level, curve]);
}

#[test]
fn changes_are_highlighted_only_while_the_switch_is_on() {
    let project = house(0);
    let mut harness = dimmer_parameters(&project);
    change_both_pages(&mut harness);

    let is_marked = |harness: &Harness<'_, App>, page: &str| {
        let page = harness.get_by_role_and_label(Role::TreeItem, page);

        page.accesskit_node().description().as_deref() == Some("Contains changed parameters")
    };
    assert!(!is_marked(&harness, "Second"));

    harness.get_by_role_and_label(Role::Button, "Highlight changes").click();
    harness.run();
    assert!(["Channels", "First", "Second"].into_iter().all(|page| is_marked(&harness, page)));

    // The marks follow an edit.
    harness.get_by_role_and_label(Role::TreeItem, "Second").click_secondary();
    harness.run();
    harness.get_by_label("Reset this page (1)").click();
    harness.run();
    assert!(is_marked(&harness, "First") && !is_marked(&harness, "Second"));

    // It is the same switch over the group objects.
    harness.get_by_role_and_label(Role::Tab, "Group objects").click();
    harness.run();
    harness.get_by_role_and_label(Role::Button, "Highlight changes").click();
    harness.run();
    harness.get_by_role_and_label(Role::Tab, "Parameters").click();
    harness.run();
    assert!(!is_marked(&harness, "First"));
}

#[test]
fn a_product_that_is_not_there_is_reported_where_its_parameters_would_be() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));
    double_click_row(&mut harness, "1.1.100 Actuator");
    harness.run();
    harness.get_by_role_and_label(Role::Tab, "Parameters").click();

    // It is read on another thread.
    let deadline = Instant::now() + Duration::from_secs(10);
    while harness.query_by_label_contains("Try again").is_none() {
        assert!(Instant::now() < deadline, "the product is still being loaded");
        thread::sleep(Duration::from_millis(5));
        harness.step();
    }
    harness.get_by_label("The product could not be loaded:");
}

// ================================================================================
// The expert mode
// ================================================================================

fn segment(placement: ResourceLocation, data: Vec<u8>, annotations: Vec<MemoryAnnotation>) -> MemorySegment {
    MemorySegment {
        id: String::new(),
        placement,
        address: placement.start(),
        size: data.len() as u32,
        memory_type: None,
        mask: vec![0xFF; data.len()],
        // The last download had zeros everywhere.
        recorded: vec![0; data.len()],
        recorded_mask: vec![0xFF; data.len()],
        data,
        annotations,
        annotation_index: Vec::new(),
    }
}

/// What a download of the dimmer could be: an address table and a parameter
/// in memory, and a key table.
fn dimmer_plan() -> DownloadPlan {
    let table = ResourceLocation::standard_memory(0x4000);
    let keys = ResourceLocation::property(17, 0, 53, 0);

    let mut memory = vec![0; 0x400];
    memory[..5].copy_from_slice(&[2, 0x11, 0x64, 0x08, 0x01]);
    memory[0x3F0] = 60;
    let level = MemoryAnnotation {
        offset: 0x3F0,
        bit_offset: 0,
        size_bits: 8,
        name: String::new(),
        param_id: "M-00FA_A-1_P-1_R-1".into(),
    };
    let mut key_row = vec![0, 1];
    key_row.extend([0xA5; 16]);

    let row = |offset, length, content| PlacedRow { offset, length, content };
    let tables = vec![
        PlacedTable {
            kind: TableKind::GroupAddresses,
            range: ImageRange::new(table, 5),
            pointers: Vec::new(),
            rows: vec![
                row(1, 2, RowContent::OwnAddress(IndividualAddress::new(1, 1, 100))),
                row(3, 2, RowContent::GroupAddress(GroupAddress([0x08, 0x01]))),
            ],
        },
        PlacedTable {
            kind: TableKind::GroupKeys,
            range: ImageRange::new(keys, 18),
            pointers: Vec::new(),
            rows: vec![row(0, 18, RowContent::GroupKey { connection: 1 })],
        },
    ];

    let step = |operation, step, transfer| ProcedureRow {
        operation,
        step,
        transfer,
        summary: String::new(),
        sections: "all".into(),
        secure_only: false,
        detail: vec![DetailField { label: "Size".into(), value: "16".into() }],
    };
    let parameters = ImageRange::new(table.with_start(0x43F0), 16);
    let procedure = ProcedureView {
        header: Vec::new(),
        rows: vec![
            step("Connect", ProcedureStep::Connect, None),
            step("WriteMem", ProcedureStep::WriteMemory { address: 0x43F0, size: 16 }, Some(parameters)),
        ],
        message: None,
    };

    // The keys go out as a property, which the memory does not show.
    let services = vec![
        Service::Wait { milliseconds: 100 },
        Service::ReadProperty {
            property: PropertyPlace { object: ObjectSelector::Index(4), object_type: Some(4), property: 7 },
            start: 1,
            count: 1,
        },
        Service::WriteMemory {
            memory: MemoryPlace {
                space: MemorySpace::Standard,
                address: 0x43F0,
                extended: false,
                relative: Some((4, 0x10)),
            },
            data: vec![60, 0],
            verify: true,
        },
        Service::WriteProperty {
            property: PropertyPlace {
                object: ObjectSelector::Type { object_type: 17, occurrence: 0 },
                object_type: Some(17),
                property: 53,
            },
            start: 1,
            count: 1,
            data: key_row.clone(),
        },
    ];
    let rehearsal = Rehearsal {
        steps: vec![RehearsedStep::default(), RehearsedStep { services, is_skipped: false }],
        stopped: None,
        max_apdu: 55,
    };

    let part = PlannedPart {
        part: LoadedPart::Application,
        procedure,
        rehearsal: Some(rehearsal),
        mask_id: "MV-0705".into(),
        required_apdu_length: 15,
        segments: vec![segment(table, memory, vec![level]), segment(keys, key_row, Vec::new())],
        is_recorded: true,
        programs: Vec::new(),
        tables,
    };

    DownloadPlan { parts: vec![part] }
}

/// The dimmer in the expert mode, with `tab` in front.
fn expert_dimmer<'a>(project: &Project, tab: &str) -> Harness<'a, App> {
    planned_dimmer(project, tab, dimmer_plan())
}

/// Have `plan` for the dimmer as if it was calculated.
fn plan_dimmer(app: &mut App, plan: DownloadPlan) {
    // The status after it fails, as with a key that is missing, which
    // leaves the plans to be looked at.
    let (worker, messages) = channel();
    let plans = BTreeMap::from([(ProjectDeviceId::new("actuator").expect("literal is an identifier"), Arc::new(plan))]);
    let planned = StatusMessage::Planned {
        plans,
        cache: ProjectStatusCache::default(),
        loaded_at: BTreeMap::new(),
        imported: BTreeSet::new(),
    };
    app.editor_mut().await_fixture_status(messages, 1);
    worker.send(planned).expect("the editor listens");
    worker.send(StatusMessage::Done(Err("a key is missing".into()))).expect("the editor listens");
}

fn planned_dimmer<'a>(project: &Project, tab: &str, plan: DownloadPlan) -> Harness<'a, App> {
    let mut harness = window_after(Theme::Light, Some(project), |app| {
        open_dimmer(app);
        plan_dimmer(app, plan);
    });

    open_settings(&mut harness);
    harness.get_by_label_contains("Show memory, tables").click();
    harness.run();
    harness.get_by_role_and_label(Role::Tab, "house").click();
    harness.run();
    double_click_row(&mut harness, "1.1.100 Actuator");
    harness.run();
    harness.get_by_role_and_label(Role::Tab, tab).click();
    harness.run();

    harness
}

fn is_in_front(harness: &Harness<'_, App>, tab: &str) -> bool {
    harness.get_by_role_and_label(Role::Tab, tab).accesskit_node().toggled() == Some(Toggled::True)
}

/// Whether an octet line like `4000 02 11` is in sight.
fn shows_octets(harness: &Harness<'_, App>, start: &str) -> bool {
    harness.query_all_by_role(Role::ListItem).any(|line| {
        let label = line.accesskit_node().label().unwrap_or_default();

        label.starts_with(start)
    })
}

#[test]
fn only_the_expert_mode_shows_what_a_download_would_do() {
    let project = house(0);
    let harness = dimmer(&project);
    assert!(harness.query_by_role_and_label(Role::Tab, "Memory").is_none());

    let harness = expert_dimmer(&project, "Memory");
    for tab in ["Group objects", "Parameters", "Memory", "Tables", "Load procedure"] {
        harness.get_by_role_and_label(Role::Tab, tab);
    }

    let mut storage = Memory::default();
    harness.state().save(&mut storage);
    set_expert_mode(false);
    App::new(&egui::Context::default(), Some(&storage), Language::English);
    assert!(expert_mode(), "the next start has it again");
}

/// The parameter is far down, so its row has to bring the octets into sight.
#[test]
fn a_parameter_is_shown_with_its_octets() {
    let project = house(0);
    let mut harness = expert_dimmer(&project, "Memory");
    assert!(shows_octets(&harness, "4000 02 11 64 08 01 00"));
    assert!(!shows_octets(&harness, "43F0"));

    let row = "43F0h 1 octet Level 3Ch  60 00h  0";
    let start = harness.get_by_role_and_label(Role::Row, row).rect().left_center() + egui::vec2(100.0, 0.0);
    harness.drag_at(start);
    harness.drop_at(start);
    harness.run();

    assert!(shows_octets(&harness, "43F0 3C 00"));
    harness.get_by_label("3Ch  60  00111100b");
    harness.get_by_label("Last download: 00h");
}

/// What stands between the two has to be in the fonts.
#[test]
fn an_association_is_shown_with_its_octets() {
    let project = house(0);
    let mut plan = dimmer_plan();
    let association = RowContent::Association { connection: 1, object: 0, sending: true, unused: false };
    plan.parts[0].tables.push(PlacedTable {
        kind: TableKind::Associations,
        range: ImageRange::new(ResourceLocation::standard_memory(0x4010), 3),
        pointers: Vec::new(),
        rows: vec![PlacedRow { offset: 1, length: 2, content: association }],
    });

    let harness = planned_dimmer(&project, "Memory", plan);
    let text = format!("Association table: 1/0/1 {} 0", icons::FORWARD);
    let labels = harness.query_all_by_role(Role::Row).filter_map(|row| row.accesskit_node().label());
    assert_eq!(labels.filter(|label| label.contains(&text)).count(), 1);
}

/// The memory tab was not opened before, and has to find the plan itself.
#[test]
fn a_row_of_a_table_and_a_step_lead_to_their_octets() {
    let project = house(0);
    let mut harness = expert_dimmer(&project, "Tables");
    double_click_row(&mut harness, "4003h 08 01 1 1/0/1 Kitchen light");
    harness.run();

    assert!(is_in_front(&harness, "Memory"));
    harness.get_by_label("08h  8  00001000b");
    let row = harness.get_by_role_and_label(Role::Row, "4003h 2 octets Address table: 1/0/1 Kitchen light 08 01 00 00");
    assert_eq!(row.accesskit_node().toggled(), Some(Toggled::True));

    harness.get_by_role_and_label(Role::Tab, "Load procedure").click();
    harness.run();
    double_click_row(&mut harness, "2 WriteMem writing memory 43F0h (16 octets) 16 4 all");
    harness.run();

    assert!(is_in_front(&harness, "Memory"));
    assert!(shows_octets(&harness, "43F0 3C 00"));
}

#[test]
fn a_step_shows_its_services_on_the_bus() {
    let project = house(0);
    let mut harness = expert_dimmer(&project, "Load procedure");

    harness.get_by_role_and_label(Role::Row, "1 Connect connecting 0 all").click();
    harness.run();
    harness.get_by_label("Nothing is sent in this step.");

    harness.get_by_role_and_label(Role::Row, "2 WriteMem writing memory 43F0h (16 octets) 16 4 all").click();
    harness.run();
    for text in [
        "Wait",
        "100 ms",
        "A_PropertyValue_Read",
        "Object 4, PID 7, element 1",
        "A_Memory_Write",
        "LSM 4 +0010h",
        "2 octets, verified",
        "3C 00",
        "A_PropertyExtValue_WriteCon",
        "OT 17, PID 53, element 1",
        "18 octets",
    ] {
        harness.get_by_label(text);
    }
    assert!(has_text(&harness, "for APDUs of up to 55 octets"));

    // The number of the group address is no secret, the key behind it is.
    harness.get_by_label(&format!("00 01{}", " ••".repeat(16)));
}

#[test]
fn a_step_says_why_its_services_are_not_known() {
    let project = house(0);
    let mut plan = dimmer_plan();
    let rehearsal = plan.parts[0].rehearsal.as_mut().expect("the plan has services");
    rehearsal.steps.truncate(1);
    rehearsal.stopped = Some(ExecutionError {
        kind: ExecutionErrorKind::Unsupported,
        control: 0,
        message: "a control nobody knows".into(),
    });
    let mut harness = planned_dimmer(&project, "Load procedure", plan);

    harness.get_by_role_and_label(Role::Row, "1 Connect connecting 0 all").click();
    harness.run();
    harness.get_by_label("a control nobody knows");

    harness.get_by_role_and_label(Role::Row, "2 WriteMem writing memory 43F0h (16 octets) 16 all").click();
    harness.run();
    assert!(has_text(&harness, "stopped at an earlier step"));
}

#[test]
fn keys_are_shown_only_when_asked_for() {
    let project = house(0);
    let mut harness = expert_dimmer(&project, "Tables");
    harness.get_by_role_and_label(Role::TreeItem, "Group key table").click();
    harness.run();

    let has_row = |harness: &Harness<'_, App>, text: &str| {
        harness.query_all_by_role(Role::Row).any(|row| row.accesskit_node().label().unwrap_or_default().contains(text))
    };
    assert!(has_row(&harness, "00 01 •• ••"));
    assert!(!has_row(&harness, "A5"));

    harness.get_by_role_and_label(Role::CheckBox, "Show keys").click();
    harness.run();
    assert!(has_row(&harness, "00 01 A5 A5"));
}

// ================================================================================
// Data types
// ================================================================================

const TYPES: &str = r#"<KNX xmlns="http://knx.org/xml/project/23"><MasterData Id="MD-1" Version="1"><DatapointTypes>
  <DatapointType Id="DPT-1" Number="1" Text="1-bit"><DatapointSubtypes>
    <DatapointSubtype Id="DPST-1-1" Number="1" Name="DPT_Switch" Text="switch"/>
    <DatapointSubtype Id="DPST-1-8" Number="8" Name="DPT_UpDown" Text="up/down"/>
  </DatapointSubtypes></DatapointType>
  <DatapointType Id="DPT-9" Number="9" Text="2-byte float value"><DatapointSubtypes>
    <DatapointSubtype Id="DPST-9-1" Number="1" Name="DPT_Value_Temp" Text="temperature"/>
  </DatapointSubtypes></DatapointType>
</DatapointTypes></MasterData></KNX>"#;

/// The house where the names of data types are known.
fn house_with_types() -> Project {
    let project = house(0);
    fs::write(project.path.with_file_name("types.xml"), TYPES).expect("a new file can be written");

    project
}

/// Draw until the other threads have read what they read.
fn wait_for_types(harness: &mut Harness<'_, App>) {
    let end = Instant::now() + Duration::from_secs(10);

    while harness.state_mut().session_mut().datapoint_types().is_none() {
        assert!(Instant::now() < end, "the types are not read");
        thread::sleep(Duration::from_millis(5));
        harness.step();
    }
    harness.run();
}

fn data_type_of(harness: &mut Harness<'_, App>, net: &str) -> Option<String> {
    harness.state_mut().editor_mut().project().nets[net].dpt.clone()
}

/// Open the net of `row`, and the list of data types in its properties.
fn open_data_types(harness: &mut Harness<'_, App>, row: &str) {
    harness.get_by_role_and_label(Role::Row, row).click();
    harness.run();
    harness.get_by_role_and_label(Role::ComboBox, "Data type").click();
    harness.run();
}

#[test]
fn a_data_type_is_found_by_its_name() {
    let project = house_with_types();
    let mut harness = window(Theme::Light, Some(&project));
    wait_for_types(&mut harness);

    open_data_types(&mut harness, "2/1/10 Blind 0");
    harness.get_by_role_and_label(Role::ListBoxOption, "9.001 temperature");
    harness.event(egui::Event::Text("updown".into()));
    harness.run();
    assert!(harness.query_by_role_and_label(Role::ListBoxOption, "9.001 temperature").is_none());

    harness.key_press(Key::Enter);
    harness.run();
    assert_eq!(data_type_of(&mut harness, "blind").as_deref(), Some("1.008"));
    assert!(harness.query_by_role(Role::ListBoxOption).is_none(), "the list closes");
    harness.get_by_role_and_label(Role::Row, "2/1/10 Blind 1.008 up/down 1 bit 0");
}

#[test]
fn a_data_type_can_be_one_that_nobody_knows() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));

    open_data_types(&mut harness, "2/1/10 Blind 0");
    harness.event(egui::Event::Text("60001.12".into()));
    harness.run();
    harness.get_by_role_and_label(Role::ListBoxOption, "Use 60001.012 (not in the list)").click();
    harness.run();

    assert_eq!(data_type_of(&mut harness, "blind").as_deref(), Some("60001.012"));
}

// ================================================================================
// Dragging
// ================================================================================

fn start_of(harness: &Harness<'_, App>, role: Role, label: &str) -> egui::Pos2 {
    let row = harness.get_all_by_role_and_label(role, label).next().expect("the row is drawn");

    row.rect().left_center() + egui::vec2(60.0, 0.0)
}

/// Press on one row, go to the other and stay there.
fn drag(harness: &mut Harness<'_, App>, from: (Role, &str), to: (Role, &str)) -> egui::Pos2 {
    let (start, end) = (start_of(harness, from.0, from.1), start_of(harness, to.0, to.1));
    harness.drag_at(start);
    harness.step();

    // A pointer that hardly moves means a click.
    for step in 1..=8 {
        harness.hover_at(start + (end - start) * (step as f32 / 8.0));
        harness.step();
    }
    harness.run_steps(2);

    end
}

fn drag_and_drop(harness: &mut Harness<'_, App>, from: (Role, &str), to: (Role, &str)) {
    let end = drag(harness, from, to);
    harness.drop_at(end);
    harness.run();
}

/// The addresses that an object of the actuator is linked with.
fn links(harness: &mut Harness<'_, App>, number: u16) -> Vec<String> {
    let project = harness.state_mut().editor_mut().project().clone();
    let nets = crate::contents::linked_nets(&project, &project.devices["actuator"], number);

    nets.into_iter().map(|net| net.address.to_string()).collect()
}

const FIRST_OBJECT: (Role, &str) = (Role::Row, "0 Channel A Switch Kitchen light 1/0/1 1 Bit 1.001 Low");

#[test]
fn a_group_address_is_linked_by_dropping_it_onto_an_object() {
    let project = plain_house();
    let mut harness = dimmer(&project);

    drag_and_drop(&mut harness, (Role::Row, "1/0/2 Hall light 1.001 1 bit 2"), FIRST_OBJECT);
    assert_eq!(links(&mut harness, 0), ["1/0/1", "1/0/2"], "it goes on sending to the first");

    // Once more changes nothing, and is no step to undo.
    let object = (Role::Row, "0 Channel A Switch Kitchen light, Hall light 1/0/1, 1/0/2 1 Bit 1.001 Low");
    drag_and_drop(&mut harness, (Role::Row, "1/0/2 Hall light 1.001 1 bit 3"), object);
    assert_eq!(links(&mut harness, 0), ["1/0/1", "1/0/2"]);

    harness.key_press_modifiers(Modifiers::COMMAND, Key::Z);
    harness.run();
    assert_eq!(links(&mut harness, 0), ["1/0/1"]);

    // The other way round it does the same.
    drag_and_drop(&mut harness, FIRST_OBJECT, (Role::Row, "2/1/10 Blind 0"));
    assert_eq!(links(&mut harness, 0), ["1/0/1", "2/1/10"]);
}

#[test]
fn an_object_does_not_take_a_group_address_of_another_type() {
    let project = house(0);
    let source = fs::read_to_string(&project.path).expect("the project was written");
    fs::write(&project.path, source.replace("net blind {", "net blind : 9.001 {")).expect("it can be written again");
    let mut harness = dimmer(&project);

    let end = drag(&mut harness, (Role::Row, "2/1/10 Blind 9.001 2 byte 0"), FIRST_OBJECT);
    harness.get_by_label("The group object has a different data type.");
    harness.drop_at(end);
    harness.run();

    assert_eq!(links(&mut harness, 0), ["1/0/1"]);
}

/// The house with a hall light that is secured, since the button is the only
/// device on it, and an actuator without Data Secure and without links.
fn secured_hall() -> Project {
    let project = plain_house();
    let source = fs::read_to_string(&project.path).expect("the project was written");

    let secured = source
        .lines()
        .map(|line| match line {
            line if line.contains("device hall_button") => line.replace("data_secure disabled", "data_secure enabled"),
            line if line.contains("device actuator") => {
                line.replace("object 0 { on kitchen_light } object 1 { on hall_light }", "")
            }
            line => line.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&project.path, secured).expect("it can be written again");

    project
}

const HALL_LIGHT: (Role, &str) = (Role::Row, "1/0/2 Hall light 1.001 1 bit 1");
const UNLINKED_OBJECT: (Role, &str) = (Role::Row, "0 Channel A Switch 1 Bit 1.001 Low");

#[test]
fn a_link_that_takes_the_protection_away_is_asked_about() {
    let project = secured_hall();
    let mut harness = dimmer(&project);
    let question = "Actuator does not use Data Secure. These group addresses will be sent unencrypted:";

    drag_and_drop(&mut harness, HALL_LIGHT, UNLINKED_OBJECT);
    harness.get_by_label(question);
    harness.get_by_label("1/0/2 Hall light");
    press(&mut harness, "Cancel");
    assert!(links(&mut harness, 0).is_empty());

    drag_and_drop(&mut harness, HALL_LIGHT, UNLINKED_OBJECT);
    press(&mut harness, "Continue without Data Secure");
    assert_eq!(links(&mut harness, 0), ["1/0/2"]);

    // Without the actuator the button has its protection back.
    let object = "0 Channel A Switch Hall light 1/0/2 1 Bit 1.001 Low";
    harness.get_by_role_and_label(Role::Row, object).click_secondary();
    harness.run();
    harness.get_by_label_contains("Unlink from 1/0/2 Hall light").click();
    harness.run();
    assert!(links(&mut harness, 0).is_empty());
    harness.get_by_label("Now secured by Data Secure: 1/0/2 Hall light");
}

/// Saving would write a project without the address that was typed.
#[test]
fn a_typed_address_is_asked_about_before_the_project_is_saved() {
    let project = secured_hall();
    let mut harness = dimmer(&project);
    let before = fs::read_to_string(&project.path).expect("the project is there");

    let start = start_of(&harness, UNLINKED_OBJECT.0, UNLINKED_OBJECT.1);
    harness.drag_at(start);
    harness.drop_at(start);
    harness.run();
    harness.get_by_role_and_label(Role::TextInput, "Group addresses").focus();
    harness.run();
    harness.event(egui::Event::Text("1/0/2".into()));
    harness.run();
    harness.key_press_modifiers(Modifiers::COMMAND, Key::S);
    harness.run();

    harness.get_by_label("Disable Data Secure for group addresses?");
    assert_eq!(fs::read_to_string(&project.path).expect("the project is there"), before);

    press(&mut harness, "Continue without Data Secure");
    assert_eq!(links(&mut harness, 0), ["1/0/2"]);
}

#[test]
fn an_object_does_not_take_secured_and_unsecured_addresses() {
    let project = house(0);
    let mut harness = dimmer(&project);

    let end = drag(&mut harness, (Role::Row, "1/0/2 Hall light 1.001 1 bit 2"), FIRST_OBJECT);
    harness.get_by_label_contains(
        "Object 0 Channel A of Actuator cannot be linked to both secured and unsecured group addresses",
    );
    harness.drop_at(end);
    harness.run();

    assert_eq!(links(&mut harness, 0), ["1/0/1"]);
}

/// The house with an actuator and a hall button that use Data Secure, so that
/// the hall light is secured and the kitchen light is not.
fn half_secured_house() -> Project {
    let project = plain_house();
    let source = fs::read_to_string(&project.path).expect("the project was written");

    let secured = source
        .lines()
        .map(|line| match line {
            line if line.contains("device hall_button") || line.contains("device actuator") => {
                line.replace("data_secure disabled", "data_secure enabled")
            }
            line => line.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&project.path, secured).expect("it can be written again");

    project
}

#[test]
fn a_link_that_needs_another_address_to_be_plain_offers_that() {
    let project = half_secured_house();
    let mut harness = dimmer(&project);
    let hall_light = (Role::Row, "1/0/2 Hall light 1.001 1 bit 2");
    let policy =
        |harness: &mut Harness<'_, App>| harness.state_mut().editor_mut().project().nets["hall_light"].security;

    drag_and_drop(&mut harness, hall_light, FIRST_OBJECT);
    harness.get_by_label_contains("Data Secure will be disabled for the following group addresses");
    harness.get_by_label("1/0/2 Hall light");
    press(&mut harness, "Cancel");
    assert_eq!(links(&mut harness, 0), ["1/0/1"]);
    assert_eq!(policy(&mut harness), NetSecurityPolicy::Automatic);

    drag_and_drop(&mut harness, hall_light, FIRST_OBJECT);
    press(&mut harness, "Continue without Data Secure");
    assert_eq!(links(&mut harness, 0), ["1/0/1", "1/0/2"]);
    assert_eq!(policy(&mut harness), NetSecurityPolicy::Plain);

    // The link and the policy are one step. What that does is said.
    harness.key_press_modifiers(Modifiers::COMMAND, Key::Z);
    harness.run();
    assert_eq!(links(&mut harness, 0), ["1/0/1"]);
    assert_eq!(policy(&mut harness), NetSecurityPolicy::Automatic);
    harness.get_by_label("Now secured by Data Secure: 1/0/2 Hall light");

    harness.key_press_modifiers(Modifiers::COMMAND | Modifiers::SHIFT, Key::Z);
    harness.run();
    harness.get_by_label("No longer secured by Data Secure: 1/0/2 Hall light");
}

#[test]
fn deleting_the_last_unsecured_device_says_what_is_secured() {
    let project = half_secured_house();
    let mut harness = window(Theme::Light, Some(&project));

    let start = start_of(&harness, Role::Row, "1.1.10 Kitchen button Kitchen");
    harness.drag_at(start);
    harness.drop_at(start);
    harness.run();
    harness.key_press(Key::Delete);
    harness.run();
    harness.get_all_by_role_and_label(Role::Button, "Delete").last().expect("the dialog has one").click();
    harness.run();

    harness.get_by_label_contains("Now secured by Data Secure: 1/0/1 Kitchen light");
}

/// The kitchen button has a product that is not there, which does not matter.
#[test]
fn an_object_is_unlinked_where_a_group_address_lists_it() {
    let project = plain_house();
    let mut harness = window(Theme::Light, Some(&project));

    double_click_row(&mut harness, "1/0/1 Kitchen light 1.001 1 bit 2");
    harness.run();
    let label = harness
        .query_all_by_role(Role::Row)
        .filter_map(|row| row.accesskit_node().label())
        .find(|label| label.contains("Kitchen button 0"))
        .expect("the object is listed");

    // The middle of the row is out of sight.
    let pos = start_of(&harness, Role::Row, &label);
    harness.hover_at(pos);
    for pressed in [true, false] {
        let button = egui::PointerButton::Secondary;
        harness.event(egui::Event::PointerButton { pos, button, pressed, modifiers: Modifiers::NONE });
    }
    harness.run();
    harness.get_all_by_label_contains("Unlink").last().expect("the menu is open").click();
    harness.run();

    let source = source_of(&mut harness);
    assert_eq!(source.matches("on kitchen_light").count(), 1, "{source}");
    assert!(source.contains("net kitchen_light"));
}

#[test]
fn delete_unlinks_a_group_object() {
    let project = plain_house();
    let mut harness = dimmer(&project);

    let start = start_of(&harness, FIRST_OBJECT.0, FIRST_OBJECT.1);
    harness.drag_at(start);
    harness.drop_at(start);
    harness.run();
    harness.key_press(Key::Delete);
    harness.run();

    assert!(links(&mut harness, 0).is_empty());
    assert!(source_of(&mut harness).contains("device actuator"));
}

#[test]
fn a_filter_is_typed_letter_by_letter() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));

    // There is one above each table. The first lists three devices.
    let filter = harness.query_all_by_role_and_label(Role::TextInput, "Filter").next();
    let filter = filter.expect("there is a filter").rect().center();
    harness.drag_at(filter);
    harness.drop_at(filter);
    harness.run();
    for letter in "hall".chars() {
        harness.event(egui::Event::Text(letter.into()));
        harness.run();
    }

    assert_eq!(drawn_rows(&harness), 4, "one device and three group addresses");
}

#[test]
fn a_parameter_is_found_by_its_name() {
    let project = house(0);
    let mut harness = dimmer_parameters(&project);
    change_both_pages(&mut harness);
    select(&mut harness, "First");

    let search = |harness: &mut Harness<'_, App>, text: &str| {
        harness.get_by_role_and_label(Role::TextInput, "Find parameters").focus();
        harness.run();
        // Letter by letter, as the field must not lose the focus on the way.
        for letter in text.chars() {
            harness.event(egui::Event::Text(letter.into()));
            harness.run();
        }
    };

    // It is on the other page, which is shown.
    search(&mut harness, "curve");
    assert!(is_selected(&harness, "Second"));
    assert!(!has_tree_item(&harness, "First"));

    // The way back keeps the page.
    harness.key_press(Key::Escape);
    harness.run();
    assert!(has_tree_item(&harness, "First"));
    assert!(is_selected(&harness, "Second"));

    search(&mut harness, "dishwasher");
    harness.get_by_label("Nothing found");
    assert!(!has_tree_item(&harness, "Second"));
}

fn room_of(harness: &mut Harness<'_, App>, device: &str) -> Option<String> {
    let project = harness.state_mut().editor_mut().project();

    project.devices[device].location.as_ref().map(ToString::to_string)
}

fn parent_of(harness: &mut Harness<'_, App>, space: &str) -> Option<String> {
    let project = harness.state_mut().editor_mut().project();

    project.spaces[space].parent.as_ref().map(ToString::to_string)
}

#[test]
fn devices_and_rooms_are_moved_by_dropping_them() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));
    let node = |label| (Role::TreeItem, label);

    // The floor is closed at first. Holding something over it opens it.
    harness.get_by_role_and_label(Role::TreeItem, "Not assigned to a room").click();
    harness.run();
    assert!(harness.query_by_role_and_label(Role::TreeItem, "Kitchen").is_none());
    let floor = drag(&mut harness, (Role::Row, "1.1.100 Actuator"), node("Ground floor"));
    harness.run_steps(60);
    let kitchen = start_of(&harness, Role::TreeItem, "Kitchen");
    harness.hover_at(floor + (kitchen - floor) * 0.5);
    harness.step();
    harness.hover_at(kitchen);
    harness.run_steps(2);
    harness.drop_at(kitchen);
    harness.run();
    assert_eq!(room_of(&mut harness, "actuator").as_deref(), Some("kitchen"));

    drag_and_drop(&mut harness, node("Hall"), node("Kitchen"));
    assert_eq!(parent_of(&mut harness, "hall").as_deref(), Some("kitchen"));

    // A room does not go into one that is in it.
    drag_and_drop(&mut harness, node("Ground floor"), node("Kitchen"));
    assert_eq!(parent_of(&mut harness, "ground_floor").as_deref(), Some("house"));

    drag_and_drop(&mut harness, node("Kitchen"), node("house"));
    assert_eq!(parent_of(&mut harness, "kitchen"), None);
}

#[test]
fn escape_ends_a_drag_without_a_change() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));
    harness.get_by_role_and_label(Role::TreeItem, "Not assigned to a room").click();
    harness.run();

    let end = drag(&mut harness, (Role::Row, "1.1.100 Actuator"), (Role::TreeItem, "Ground floor"));
    harness.key_press(Key::Escape);
    harness.step();
    harness.drop_at(end);
    harness.run();

    assert_eq!(room_of(&mut harness, "actuator"), None);
}

/// Click a row where nothing is in front of it, `modifiers` held down.
fn click_row(harness: &mut Harness<'_, App>, label: &str, modifiers: Modifiers) {
    let pos = start_of(harness, Role::Row, label);
    harness.hover_at(pos);
    for pressed in [true, false] {
        let button = egui::PointerButton::Primary;
        harness.event_modifiers(egui::Event::PointerButton { pos, button, pressed, modifiers }, modifiers);
    }
    // Two in a row are not meant as a double click.
    harness.run_steps(30);
    harness.run();
}

fn undo(harness: &mut Harness<'_, App>) {
    harness.key_press_modifiers(Modifiers::COMMAND, Key::Z);
    harness.run();
}

#[test]
fn several_devices_go_into_a_room_as_one_step() {
    let project = house(0);
    let mut harness = window(Theme::Light, Some(&project));
    let rooms = |harness: &mut Harness<'_, App>| {
        ["kitchen_button", "hall_button", "actuator"].map(|device| room_of(harness, device).unwrap_or_default())
    };

    click_row(&mut harness, "1.1.9 Hall button Hall", Modifiers::NONE);
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::SHIFT);
    harness.get_by_label("3 entries selected");

    // Also one that is there already.
    let (device, floor) = ((Role::Row, "1.1.10 Kitchen button Kitchen"), (Role::TreeItem, "Ground floor"));
    drag_and_drop(&mut harness, device, floor);
    assert_eq!(rooms(&mut harness), ["ground_floor"; 3]);

    undo(&mut harness);
    assert_eq!(rooms(&mut harness), ["kitchen", "hall", ""]);

    // A row that is not selected goes alone.
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);
    click_row(&mut harness, "1.1.9 Hall button Hall", Modifiers::COMMAND);
    drag_and_drop(&mut harness, device, floor);
    assert_eq!(rooms(&mut harness), ["ground_floor", "hall", ""]);
}

#[test]
fn several_group_addresses_are_linked_with_an_object_or_none() {
    let project = plain_house();
    let mut harness = dimmer(&project);

    // The first one is linked with it already.
    click_row(&mut harness, "1/0/1 Kitchen light 1.001 1 bit 2", Modifiers::NONE);
    click_row(&mut harness, "2/1/10 Blind 0", Modifiers::SHIFT);
    drag_and_drop(&mut harness, (Role::Row, "1/0/2 Hall light 1.001 1 bit 2"), FIRST_OBJECT);
    assert_eq!(links(&mut harness, 0), ["1/0/1", "1/0/2", "2/1/10"]);

    undo(&mut harness);
    assert_eq!(links(&mut harness, 0), ["1/0/1"]);

    let source = source_of(&mut harness);
    fs::write(&project.path, source.replace("net blind {", "net blind : 9.001 {")).expect("it can be written again");
    let mut harness = dimmer(&project);
    click_row(&mut harness, "1/0/2 Hall light 1.001 1 bit 2", Modifiers::NONE);
    click_row(&mut harness, "2/1/10 Blind 9.001 2 byte 0", Modifiers::COMMAND);
    let end = drag(&mut harness, (Role::Row, "2/1/10 Blind 9.001 2 byte 0"), FIRST_OBJECT);
    harness.get_by_label_contains("2/1/10 Blind: ");
    harness.drop_at(end);
    harness.run();
    assert_eq!(links(&mut harness, 0), ["1/0/1"]);
}

/// Both the hall light, which is secured, and the blind go to an actuator
/// without Data Secure.
#[test]
fn several_links_are_asked_about_at_once() {
    let project = secured_hall();
    let mut harness = dimmer(&project);

    for _ in 0..2 {
        click_row(&mut harness, HALL_LIGHT.1, Modifiers::NONE);
        click_row(&mut harness, "2/1/10 Blind 0", Modifiers::COMMAND);
        drag_and_drop(&mut harness, HALL_LIGHT, UNLINKED_OBJECT);
        harness.get_by_label("1/0/2 Hall light");
        assert!(links(&mut harness, 0).is_empty(), "nothing is done before the answer");

        press(&mut harness, "Cancel");
        assert!(links(&mut harness, 0).is_empty());
    }

    drag_and_drop(&mut harness, HALL_LIGHT, UNLINKED_OBJECT);
    press(&mut harness, "Continue without Data Secure");
    assert_eq!(links(&mut harness, 0), ["1/0/2", "2/1/10"]);

    undo(&mut harness);
    assert!(links(&mut harness, 0).is_empty());
}

#[test]
fn several_rows_are_deleted_as_one_step() {
    let project = plain_house();
    let mut harness = window(Theme::Light, Some(&project));
    let before = source_of(&mut harness);

    click_row(&mut harness, "1/0/1 Kitchen light 1.001 1 bit 2", Modifiers::NONE);
    click_row(&mut harness, "2/1/10 Blind 0", Modifiers::COMMAND);
    harness.key_press(Key::Delete);
    harness.run();
    let source = source_of(&mut harness);
    assert!(
        !source.contains("net kitchen_light") && !source.contains("net blind") && source.contains("net hall_light")
    );
    assert!(harness.query_all_by_label_contains("Deleted 2 entries and 2 links").count() > 0);
    undo(&mut harness);
    assert_eq!(source_of(&mut harness), before);

    // The question names the devices.
    click_row(&mut harness, "1.1.9 Hall button Hall", Modifiers::NONE);
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::COMMAND);
    harness.key_press(Key::Delete);
    harness.run();
    harness.get_by_label("Delete 2 entries?");
    harness.get_by_role_and_label(Role::Label, "1.1.100 Actuator");
    harness.get_all_by_role_and_label(Role::Button, "Delete").last().expect("the dialog has one").click();
    harness.run();
    let source = source_of(&mut harness);
    assert!(!source.contains("device actuator") && !source.contains("device hall_button"));
    assert!(source.contains("device kitchen_button"));
}

#[test]
fn several_objects_are_unlinked_as_one_step() {
    let project = plain_house();
    let mut harness = dimmer(&project);
    let second = harness
        .query_all_by_role(Role::Row)
        .filter_map(|row| row.accesskit_node().label())
        .find(|label| label.starts_with("1 ") && label.contains("Hall light 1/0/2"));

    click_row(&mut harness, FIRST_OBJECT.1, Modifiers::NONE);
    click_row(&mut harness, &second.expect("the object is listed"), Modifiers::COMMAND);
    harness.key_press(Key::Delete);
    harness.run();
    assert!(links(&mut harness, 0).is_empty() && links(&mut harness, 1).is_empty());

    undo(&mut harness);
    assert_eq!((links(&mut harness, 0).len(), links(&mut harness, 1).len()), (1, 1));
}

// ================================================================================
// Security, KNX/IP and keys
// ================================================================================

const LABEL: &str = "AD5N5L-N654AA-CAQDAQ-CQMBYI-BEFAWD-ANBYHX";

fn show_section(harness: &mut Harness<'_, App>, section: &str) {
    harness.get_all_by_role_and_label(Role::Tab, section).last().expect("the item has it").click();
    harness.run();
}

/// Choose one of the options of a property.
fn choose(harness: &mut Harness<'_, App>, property: &str, option: &str) {
    harness.get_by_role_and_label(Role::ComboBox, property).click();
    harness.run();
    harness.get_by_role_and_label(Role::Button, option).click();
    harness.run();
}

fn enter_property(harness: &mut Harness<'_, App>, label: &str, text: &str) {
    type_property(harness, label, text);
    harness.key_press(Key::Enter);
    harness.run();
}

fn actuator() -> ProjectDeviceId {
    ProjectDeviceId::new("actuator").expect("literal is an identifier")
}

fn has_text(harness: &Harness<'_, App>, text: &str) -> bool {
    harness.query_all_by_label_contains(text).next().is_some()
}

#[test]
fn a_certificate_is_checked_hidden_and_tells_the_serial_number() {
    let project = plain_house();
    let mut harness = dimmer(&project);
    show_section(&mut harness, "Security");

    press(&mut harness, "Enter: Device certificate");
    type_property(&mut harness, "Device certificate", "AD5N5L-N654AA");
    assert!(has_text(&harness, "The 36 characters on the device label"));
    assert!(harness.get_by_role_and_label(Role::Button, "Apply").accesskit_node().is_disabled());

    type_property(&mut harness, "Device certificate", LABEL);
    harness.get_by_label("Serial number: 00FA:DEADBEEF");
    harness.get_by_label("The device will be assigned this serial number.");
    harness.key_press(Key::Enter);
    harness.run();

    let serial = harness.state_mut().editor_mut().project().devices[&actuator()].serial;
    assert_eq!(serial, Some([0x00, 0xFA, 0xDE, 0xAD, 0xBE, 0xEF]));
    harness.get_by_label("Device certificate: hidden");
    assert!(!has_text(&harness, LABEL));

    press(&mut harness, "Show: Device certificate");
    harness.get_by_label(LABEL);

    // Whoever comes back to it does not find it open.
    select(&mut harness, "Ground floor");
    harness.key_press_modifiers(Modifiers::ALT, Key::ArrowLeft);
    harness.run();
    assert!(!has_text(&harness, LABEL));

    press(&mut harness, "Delete: Device certificate");
    assert!(has_text(&harness, "The label should be kept"));
    harness.get_all_by_role_and_label(Role::Button, "Delete").last().expect("the dialog has one").click();
    harness.run();
    harness.get_by_role_and_label(Role::Button, "Enter: Device certificate");
}

#[test]
fn a_tool_key_is_changed_and_waits_for_the_next_download() {
    let project = plain_house();
    let mut harness = dimmer(&project);
    let key = EditableKey::DeviceToolKey(actuator());
    let old = "00112233445566778899AABBCCDDEEFF";
    harness.state_mut().editor_mut().persist_key(&key, old).expect("the key is stored");
    // Whatever is stored outside of the window is seen on coming back to it.
    select(&mut harness, "Ground floor");
    harness.key_press_modifiers(Modifiers::ALT, Key::ArrowLeft);
    harness.run();
    show_section(&mut harness, "Security");
    assert!(!has_text(&harness, "The device still uses the previous key"));

    press(&mut harness, "Replace: Tool key");
    assert!(has_text(&harness, "The existing key is then deleted"));
    assert!(harness.get_by_role_and_label(Role::Button, "Replace").accesskit_node().is_disabled());
    harness.get_by_role_and_label(Role::Button, &format!("{}  Generate", icons::KEY)).click();
    harness.run();
    harness.get_by_role_and_label(Role::Button, "Replace").click();
    harness.run();

    assert!(has_text(&harness, "The device still uses the previous key"));
    let editor = harness.state_mut().editor_mut();
    assert_eq!(editor.devices_with_other_key(&key).expect("the keys read"), [actuator()]);
    let stored = editor.stored_keys(&[key]).expect("the keys read").remove(0).expect("it is there");
    assert_eq!(stored.text.as_str().map(str::len), Ok(32));
    assert_ne!(stored.text.as_str(), Ok(old));
}

#[test]
fn group_keys_are_replaced_once_the_consequences_are_known() {
    let project = secured_house();
    let mut harness = window_after(Theme::Light, Some(&project), |app| {
        open_product(app, DIMMER);
        app.editor_mut().save(None).expect("the save makes the keys");
    });
    let net = |id: &str| EditableKey::GroupKey { net: NetId::new(id).expect("a literal"), epoch: KeyEpoch(1) };
    let keys = [net("kitchen_light"), net("hall_light")];
    let stored = |harness: &mut Harness<'_, App>| {
        let stored = harness.state_mut().editor_mut().stored_keys(&keys).expect("the keys read").into_iter();
        stored.map(|key| key.map(|key| key.text)).collect::<Vec<_>>()
    };
    let before = stored(&mut harness);
    assert!(before.iter().all(Option::is_some));
    let button = format!("{}  Replace and program", icons::KEY);

    harness.get_by_role_and_label(Role::TreeItem, "Group addresses").click();
    harness.run();
    show_section(&mut harness, "Security");
    harness.get_by_role_and_label(Role::Button, &button).click();
    harness.run();

    // No device has been loaded, so there is none to program now.
    assert!(has_text(&harness, "New random keys will be generated for"));
    assert!(has_text(&harness, "have not been programmed with their current individual address"));
    harness.get_by_role_and_label(Role::Button, "Cancel").click();
    harness.run();
    assert_eq!(stored(&mut harness), before);

    harness.get_by_role_and_label(Role::Button, &button).click();
    harness.run();
    harness.get_by_role_and_label(Role::Button, "Replace").click();
    harness.run();
    assert!(has_text(&harness, "group keys have been replaced"));
    assert!(before.iter().zip(stored(&mut harness)).all(|(before, after)| *before != after));
}

#[test]
fn a_certificate_of_another_device_is_refused() {
    let project = plain_house();
    let mut harness = dimmer(&project);
    enter_property(&mut harness, "Serial number", "00FA:00000001");
    show_section(&mut harness, "Security");

    press(&mut harness, "Enter: Device certificate");
    type_property(&mut harness, "Device certificate", LABEL);
    assert!(has_text(&harness, "This certificate belongs to another device"));
    assert!(harness.get_by_role_and_label(Role::Button, "Apply").accesskit_node().is_disabled());
}

/// The house with a KNX/IP line that has the actuator on it, and a coupler to
/// an RF line.
fn networked_house() -> Project {
    let project = plain_house();
    let source = fs::read_to_string(&project.path).expect("the project is there");
    let moved = source.lines().filter(|line| !line.contains("device actuator")).collect::<Vec<_>>().join("\n");

    let actuator = device("actuator", "1.0.100", "name \"Actuator\"");
    let coupler = device("coupler", "1.3.0", "name \"Coupler\" routing filter");
    let lines = format!(
        "area 1 house {{\nline 0 backbone {{ medium ip domain \"224.0.23.12\" project_installation_id 1.0\n{actuator}}}\n\
         line 3 attic {{ medium rf domain \"00:FA:00:00:00:01\"\n{coupler}}}"
    );
    fs::write(&project.path, moved.replace("area 1 house {", &lines)).expect("it can be written again");

    project
}

/// A window that shows the actuator of that house as a KNX IP Secure device.
fn ip_device<'a>(project: &Project) -> Harness<'a, App> {
    let product = DIMMER.replace(
        "IsSecureEnabled=\"true\"",
        "IsSecureEnabled=\"true\" IPConfig=\"Tool\" AdditionalAddressesCount=\"2\" MaxUserEntries=\"3\" \
         MaxTunnelingUserEntries=\"2\"",
    );
    let mut harness = window_after(Theme::Light, Some(project), |app| open_product(app, &product));
    harness.get_by_role_and_label(Role::TreeItem, "Not assigned to a room").click();
    harness.run();
    double_click_row(&mut harness, "1.0.100 Actuator");
    harness.run();

    harness
}

#[test]
fn a_device_gets_its_place_in_the_network() {
    let project = networked_house();
    let mut harness = ip_device(&project);
    let ip_of = |harness: &mut Harness<'_, App>| {
        harness.state_mut().editor_mut().project().devices[&actuator()].ip.clone().expect("it is set up")
    };

    show_section(&mut harness, "IP");
    choose(&mut harness, "IP address assignment", "Automatic (DHCP)");
    assert_eq!(ip_of(&mut harness).friendly_name, "Actuator");

    press(&mut harness, "Fill with unused addresses");
    let tunnels = [IndividualAddress::new(1, 0, 101), IndividualAddress::new(1, 0, 102)];
    assert_eq!(ip_of(&mut harness).additional_individual_addresses, tunnels);
    assert!(harness.query_by_label("Fill with unused addresses").is_none(), "there is no room left");
    enter_property(&mut harness, "Additional addresses", "1.0.101, 1.0.102, 1.0.103");
    assert!(has_text(&harness, "The device supports up to 2 additional addresses"));

    choose(&mut harness, "IP address assignment", "Fixed");
    type_property(&mut harness, "IP address", "192.168.1");
    assert!(has_text(&harness, "“192.168.1” is not a valid IP address"));
    type_property(&mut harness, "IP address", "192.168.1.20");
    type_property(&mut harness, "Default gateway", "192.168.1.1");
    press(&mut harness, "Apply");
    let fixed = IpAssignment::Fixed {
        address: [192, 168, 1, 20],
        subnet_mask: [255, 255, 255, 0],
        default_gateway: [192, 168, 1, 1],
    };
    assert_eq!(ip_of(&mut harness).assignment, fixed);

    enter_property(&mut harness, "Multicast TTL", "300");
    assert!(has_text(&harness, "From 0 to 255"));
}

#[test]
fn ip_secure_makes_passwords_and_does_not_end_without_a_question() {
    let project = networked_house();
    let mut harness = ip_device(&project);
    show_section(&mut harness, "IP");
    choose(&mut harness, "IP address assignment", "Automatic (DHCP)");
    press(&mut harness, "Fill with unused addresses");

    show_section(&mut harness, "Security");
    choose(&mut harness, "Tunnelling", "Secured");
    assert!(has_text(&harness, "KNX IP Secure requires Data Secure"));
    choose(&mut harness, "Data Secure", "On");
    choose(&mut harness, "Tunnelling", "Secured");
    harness.get_by_label("Password for 1.0.102");
    assert_eq!(harness.query_all_by_label("Created when the project is saved").count(), 4);

    harness.key_press_modifiers(Modifiers::COMMAND, Key::S);
    harness.run();
    harness.get_by_label("Password for 1.0.102: hidden");
    press(&mut harness, "Replace: Commissioning password");
    assert!(has_text(&harness, "The device keeps its existing password until"));
    type_property(&mut harness, "Commissioning password", "open sesame");
    press(&mut harness, "Replace");
    press(&mut harness, "Show: Commissioning password");
    harness.get_by_label("open sesame");

    let is_on = |harness: &mut Harness<'_, App>| {
        harness.state_mut().editor_mut().project().devices[&actuator()].data_secure.is_enabled()
    };
    choose(&mut harness, "Data Secure", "Off");
    assert!(has_text(&harness, "without a password"));
    press(&mut harness, "Cancel");
    assert!(is_on(&mut harness));
    choose(&mut harness, "Data Secure", "Off");
    press(&mut harness, "Continue without Data Secure");
    assert!(!is_on(&mut harness));
}

#[test]
fn a_line_routes_securely_only_if_its_routers_can() {
    let project = networked_house();
    let mut harness = ip_device(&project);
    show_section(&mut harness, "IP");
    choose(&mut harness, "IP address assignment", "Automatic (DHCP)");

    show_topology(&mut harness);
    select(&mut harness, "1 house");
    select(&mut harness, "1.0 backbone");
    enter_property(&mut harness, "Synchronisation latency (%)", "20");
    assert!(source_of(&mut harness).contains("sync_latency_fraction 51"));
    enter_property(&mut harness, "Project and installation number", "1.16");
    assert!(has_text(&harness, "“1.16” is not valid"));

    show_section(&mut harness, "Security");
    assert!(harness.query_by_label("Backbone key").is_none());
    choose(&mut harness, "Routing", "Secured");
    assert!(has_text(&harness, "It must be enabled first for: Actuator"));

    harness.state_mut().editor_mut().set_data_secure(&actuator(), "", true).expect("the product has it");
    harness.run();
    choose(&mut harness, "Routing", "Secured");
    harness.get_by_label("Backbone key");
    assert!(source_of(&mut harness).contains("ip_routing secure"));
}

/// The router that has the previous key is named, and is programmed only once
/// that is wanted.
#[test]
fn a_backbone_key_is_replaced_and_its_routers_are_offered_for_programming() {
    let project = networked_house();
    let mut harness = ip_device(&project);
    show_section(&mut harness, "IP");
    choose(&mut harness, "IP address assignment", "Automatic (DHCP)");
    harness.state_mut().editor_mut().set_data_secure(&actuator(), "", true).expect("the product has it");
    show_topology(&mut harness);
    select(&mut harness, "1 house");
    select(&mut harness, "1.0 backbone");
    show_section(&mut harness, "Security");
    choose(&mut harness, "Routing", "Secured");
    harness.state_mut().editor_mut().save(None).expect("the save makes the keys");

    // As a load leaves it.
    let store = ProjectStore::open(&project.path).expect("the project opens");
    let keys = store.keys().expect("it has keys").list().expect("they read").into_iter();
    let backbone_key = keys.filter(|key| key.id.kind == KeyKind::BackboneKey);
    let record = DeviceProgrammingRecord {
        individual_address_loaded: true,
        individual_address: Some([0x10, 100]),
        loaded_credentials: backbone_key.filter_map(|key| CredentialCommitment::from_metadata(&key)).collect(),
        ..Default::default()
    };
    assert_eq!(record.loaded_credentials.len(), 1);
    let mut writer = store.into_writer().expect("nobody else writes");
    writer.begin_mutation().expect("the state can be written");
    let event = ProjectEvent::RecordProgrammingState { device: "actuator".into(), record };
    writer.record(event).expect("it is recorded");
    drop(writer);

    select(&mut harness, "1.3 attic");
    select(&mut harness, "1.0 backbone");
    show_section(&mut harness, "Security");
    assert!(!has_text(&harness, "Still using the previous key"));
    press(&mut harness, "Replace: Backbone key");
    assert!(has_text(&harness, "over secure routing"));
    harness.get_by_role_and_label(Role::Button, &format!("{}  Generate", icons::KEY)).click();
    harness.run();
    harness.get_by_role_and_label(Role::Button, "Replace").click();
    harness.run();

    assert!(has_text(&harness, "Transfer the new key?"));
    assert!(has_text(&harness, "Each device must be reachable through its own tunnel"));
    press(&mut harness, "Cancel");
    assert!(has_text(&harness, "Still using the previous key: 1.0.100 Actuator"));
}

#[test]
fn the_domain_of_a_line_and_what_its_coupler_passes_on_are_edited() {
    let project = networked_house();
    let mut harness = window(Theme::Light, Some(&project));
    show_topology(&mut harness);
    select(&mut harness, "1 house");
    select(&mut harness, "1.3 attic");

    assert!(harness.query_by_role_and_label(Role::Tab, "IP").is_none());
    enter_property(&mut harness, "Domain address", "00:FA");
    assert!(has_text(&harness, "“00:FA” is not a valid RF domain address"));
    enter_property(&mut harness, "Domain address", "00:FA:12:34:56:78");
    assert!(source_of(&mut harness).contains("00:FA:12:34:56:78"));

    double_click_row(&mut harness, "1.3.0 Coupler");
    harness.run();
    choose(&mut harness, "Group telegrams", "Block all");
    assert!(source_of(&mut harness).contains("routing block_all"));
}

#[test]
fn a_line_gets_another_number_with_the_addresses_on_it() {
    let project = plain_house();
    let mut harness = window(Theme::Light, Some(&project));
    show_topology(&mut harness);
    select(&mut harness, "1.1 ground_floor");
    let before = source_of(&mut harness);

    enter_property(&mut harness, "Number", "2");
    assert!(has_text(&harness, "1.2 already exists"));
    enter_property(&mut harness, "Number", "16");
    assert!(has_text(&harness, "From 0 to 15"));
    assert_eq!(source_of(&mut harness), before);

    enter_property(&mut harness, "Number", "5");
    harness.get_by_label("Change 1.1 to 1.5?");
    harness.get_by_label(&format!("1.1.9 Hall button {} 1.5.9", icons::BECOMES));
    press(&mut harness, "Cancel");
    assert_eq!(source_of(&mut harness), before);

    enter_property(&mut harness, "Number", "5");
    press(&mut harness, "Change");
    assert!(source_of(&mut harness).contains("address 1.5.100"));
    assert!(is_selected(&harness, "1.5 ground_floor"), "the pane stays on the line");

    // The area takes the lines in it along. One without devices is not asked about.
    select(&mut harness, "1 house");
    enter_property(&mut harness, "Number", "3");
    press(&mut harness, "Change");
    assert!(is_selected(&harness, "3 house"));
    assert!(has_tree_item(&harness, "3.5 ground_floor"), "it is still open");
    assert!(source_of(&mut harness).contains("address 3.5.9"));

    select(&mut harness, "3.2 garden");
    enter_property(&mut harness, "Number", "7");
    assert!(is_selected(&harness, "3.7 garden"));
}

#[test]
fn a_line_gets_another_medium_with_a_domain_of_its_own() {
    let project = plain_house();
    let mut harness = window(Theme::Light, Some(&project));
    show_topology(&mut harness);
    select(&mut harness, "1.2 garden");
    let line = |harness: &mut Harness<'_, App>| {
        harness.state_mut().editor_mut().project().line_topology(1, 2).expect("the line is there")
    };

    choose(&mut harness, "Medium", "RF");
    assert_eq!(line(&mut harness).medium, Medium::Rf);
    assert!(line(&mut harness).domain.is_some());

    choose(&mut harness, "Medium", "IP");
    assert!(line(&mut harness).ip.is_some());

    choose(&mut harness, "Medium", "TP");
    assert_eq!((line(&mut harness).medium, line(&mut harness).domain), (Medium::Tp1, None));
    assert!(line(&mut harness).ip.is_none());

    // Whether the devices on the other line can do that is in their packages,
    // which are not there.
    select(&mut harness, "1.1 ground_floor");
    let before = source_of(&mut harness);
    choose(&mut harness, "Medium", "RF");
    assert_eq!(source_of(&mut harness), before);
}

#[test]
fn a_keyring_is_written_and_read_with_its_password() {
    let project = plain_house();
    let file = project.path.with_file_name("house.knxkeys");
    let mut harness = window(Theme::Light, Some(&project));
    harness.key_press_modifiers(Modifiers::COMMAND, Key::S);
    harness.run();

    // The key store is made with the first key.
    show_section(&mut harness, "Security");
    press(&mut harness, "Enter: BCU key");
    type_property(&mut harness, "BCU key", "0000BEEF");
    press(&mut harness, "Apply");

    harness.state_mut().workspace_mut().choose_keyring(KeyringUse::Export, file.clone());
    harness.run();
    type_property(&mut harness, "Password", "Käse");
    assert!(has_text(&harness, "without umlauts"));
    type_property(&mut harness, "Password", "secret");
    press(&mut harness, "Export");
    assert!(has_text(&harness, "Keys exported to"));
    assert!(file.exists());

    harness.state_mut().workspace_mut().choose_keyring(KeyringUse::Import, file);
    harness.run();
    type_property(&mut harness, "Password", "wrong");
    harness.key_press(Key::Enter);
    harness.run();
    harness.get_by_role_and_label(Role::TextInput, "Password");
    type_property(&mut harness, "Password", "secret");
    harness.key_press(Key::Enter);
    harness.run();
    assert!(has_text(&harness, "Keyring imported"));
}

/// Draws real pictures, and leaves them in the directory named by
/// `ZWEIDRAEHTE_UI_PICTURES` for a look at them. `ZWEIDRAEHTE_UI_PROJECT`
/// names a project to draw in place of the made-up house.
fn draw_in_every_colour(theme: Theme, name: &str) {
    let house = house(40);
    let path = std::env::var_os("ZWEIDRAEHTE_UI_PROJECT").map_or(house.path, PathBuf::from);
    let project = Project { path, _directory: house._directory };
    let pictures = std::env::var_os("ZWEIDRAEHTE_UI_PICTURES").map(PathBuf::from);

    // Closed again, a project is a card on the start page.
    for page in ["project", "home"] {
        let mut harness = window(theme, Some(&project));
        if page == "home" {
            harness.get_by_label_contains("Close house").click();
            harness.run();
        } else {
            harness.get_all_by_label("Split pane to the right").next().expect("a pane has it").click();
            harness.run();
            harness.get_by_role_and_label(Role::TreeItem, "Not assigned to a room").click();
            harness.run();
        }

        let picture = harness.render().expect("the adapter draws");

        if let Some(directory) = &pictures {
            let path = directory.join(format!("{page}-{name}.png"));
            picture.save(path).expect("the directory for the pictures can be written to");
        }

        // The corner at the top left is the bar with the tabs.
        let title = Palette::new(theme, DEFAULT_COLOUR).title;
        assert_eq!(picture.get_pixel(12, 12).0, title.to_array(), "{name} {page}");
    }

    let tab = project.path.file_stem().expect("the project is a file").to_string_lossy().into_owned();

    // The other colours, chosen in the settings.
    for (colour_name, colour) in texts().colours.into_iter().zip(COLOURS).skip(1) {
        let mut harness = window(theme, Some(&project));
        open_settings(&mut harness);
        harness.get_by_role_and_label(Role::RadioButton, colour_name).click();
        harness.run();

        // One picture is of the settings, the others are of the project.
        if colour != COLOURS[1] {
            harness.get_by_role_and_label(Role::Tab, &tab).click();
            harness.run();
        }

        let picture = harness.render().expect("the adapter draws");

        if let Some(directory) = &pictures {
            let path = directory.join(format!("{}-{name}.png", colour_name.to_lowercase()));
            picture.save(path).expect("the directory for the pictures can be written to");
        }

        let title = Palette::new(theme, colour).title;
        assert_eq!(picture.get_pixel(12, 12).0, title.to_array(), "{name} {colour_name}");
    }
}

// One test for each theme, since the pictures are slow to draw and the two
// can be drawn side by side.

#[test]
#[ignore = "needs a graphics adapter; run with --ignored"]
fn the_light_theme_draws_in_every_colour() {
    draw_in_every_colour(Theme::Light, "light");
}

#[test]
#[ignore = "needs a graphics adapter; run with --ignored"]
fn the_dark_theme_draws_in_every_colour() {
    draw_in_every_colour(Theme::Dark, "dark");
}
