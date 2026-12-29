//! One open project: a toolbar, any number of panes, and the properties of
//! what is selected.
//!
//! A pane is a tree with a table beside it. There can be several, so that
//! devices and group addresses, or two lines, can be seen together.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::PathBuf;
use std::time::Duration;

use eframe::egui::containers::menu::MenuButton;
use eframe::egui::{
    Align, Align2, Button, CentralPanel, Context, CursorIcon, FontId, Frame, Key, Label, Layout as Arrangement, Margin,
    Modifiers, Panel, PointerButton, Rect, Response, RichText, Sense, TextStyle, Ui, UiBuilder, Vec2, WidgetInfo,
    accesskit, pos2, vec2,
};
use rfd::AsyncFileDialog;
use zweidraehte_client::{FoundInterface, IndividualAddress};
use zweidraehte_editor::keys::EditableKey;
use zweidraehte_editor::worker::OperationRequest;
use zweidraehte_editor::{DeviceLoad, OperationId, OperationPoll, ProjectEditor, Session, StatusPoll, error_message};
use zweidraehte_project::{AuthoredProject, NetId, ProjectDevice, ProjectDeviceId, SegmentRef};

use crate::adding::AddForm;
use crate::catalog::{import_report, unreadable_report};
use crate::certificates::{CertificateForm, IMAGE_FILES, device_of};
use crate::connection::{Interfaces, name_of};
use crate::contents::{self, Content, Entry, Tab, by_address, linked_nets, segments};
use crate::details::default_line;
use crate::dialog::{self, Choice, Heading, Question, Reason, ask};
use crate::drag::{self, Dropped};
use crate::expert::{self, PlanView, ShowOctets};
use crate::files::FilePicker;
use crate::home::project_name;
use crate::icons::{self, Icon};
use crate::key_change::{Consequences, secured_nets};
use crate::language::{Language, language, texts};
use crate::layout::{Direction, Layout, PaneId, SPLITTER};
use crate::monitor::{Monitor, MonitorView, Page};
use crate::navigation::{History, Item, Place, View};
use crate::network::AddressForm;
use crate::operations::{self, Command, CurrentAddressForm, ListAction, OperationsView};
use crate::panes::{PaneButton, show_dividers, show_head, show_pane_buttons, show_selector, splitter, within};
use crate::parameters::{ParameterAction, ParameterView};
use crate::properties::{self, Change, Form, Properties, Request, Section, TextField, changed_by, shared_properties};
use crate::renumber::renumbered;
use crate::secrets::{KeyForm, KeyringForm, KeyringUse, StoredKeys, removal_question};
use crate::security::{Assessment, assess, assess_all, assess_step};
use crate::settings::expert_mode;
use crate::structure::{self, Action, Addition};
use crate::table::RowAction;
use crate::theme::{Palette, strong};
use crate::tree::{Node, TreeState, path_to};
use crate::widgets::{
    BAR_HEIGHT, ROUND_BUTTON, badge, bar, draw_on, icon_button, message_bar, name_button, round_button, tab_button,
};

// ================================================================================
// One pane
// ================================================================================

/// A place in the project, and what is drawn of it. The nodes and the tabs
/// are kept until the place or the project changes.
struct Pane {
    place: Place,
    nodes: Vec<Node<Item>>,
    /// Shared by the views: an item with something below it is in one only,
    /// or is the same search folder in both.
    tree: TreeState<Item>,
    tabs: Vec<Tab>,
    active_tab: usize,
    /// What was entered into the parameters in this frame.
    entered: Vec<Result<Change, String>>,
    /// What it shows of the monitor, also while it shows something else.
    monitor: MonitorView,
}

impl Pane {
    fn new(session: &Session, view: View) -> Self {
        let place = Place::start(view);
        let nodes = contents::tree(session, view);

        // Every view starts with its root open and one level more, which is
        // enough to see how the project is laid out. What a search folder
        // has found can be long, and is in the table as well.
        let mut tree = TreeState::default();
        for root in View::ALL.into_iter().flat_map(|view| contents::tree(session, view)) {
            for node in &root.children {
                tree.set_open(node.key.clone(), root.key == Item::Project);
            }
            tree.set_open(root.key, true);
        }

        Self {
            nodes,
            tabs: contents::tabs(session, view, &place.item),
            tree,
            active_tab: 0,
            entered: Vec::new(),
            monitor: MonitorView::default(),
            place,
        }
    }

    fn go_to(&mut self, session: &Session, place: Place) {
        if self.place.view != place.view {
            self.nodes = contents::tree(session, place.view);
        }

        // From one line to the next, stay on the tab for the devices.
        let id = self.tabs.get(self.active_tab).map(|tab| tab.id());
        self.tabs = contents::tabs(session, place.view, &place.item);
        self.active_tab = self.tabs.iter().position(|tab| Some(tab.id()) == id).unwrap_or(0);

        self.tree.reveal(&self.nodes, &place.item);
        self.place = place;
    }

    /// Show the project as it is now, in the same place if that is still
    /// there, or else in the closest thing it was in.
    fn refresh(&mut self, session: &Session) {
        let above = self.path();
        self.nodes = contents::tree(session, self.place.view);

        // A device that has been programmed leaves the search folder. It is
        // still the one that is shown, with what is typed into its parameters.
        let found = self.place.item.found();
        if path_to(&self.nodes, &self.place.item).is_none() && path_to(&self.nodes, &found).is_some() {
            self.tree.reveal(&self.nodes, &found);
            self.place.item = found;
        }

        if path_to(&self.nodes, &self.place.item).is_none() {
            let left =
                above.into_iter().rev().map(|(_, _, item)| item).find(|item| path_to(&self.nodes, item).is_some());
            let place = Place { view: self.place.view, item: left.unwrap_or(Item::Project) };

            return self.go_to(session, place);
        }

        let id = self.tabs.get(self.active_tab).map(|tab| tab.id());
        let before = std::mem::replace(&mut self.tabs, contents::tabs(session, self.place.view, &self.place.item));

        for old in before {
            if let Some(tab) = self.tabs.iter_mut().find(|tab| tab.id() == old.id()) {
                tab.look_like(old, session);
            }
        }
        self.active_tab = self.tabs.iter().position(|tab| Some(tab.id()) == id).unwrap_or(0);
    }

    /// Stay with what the pane shows and has selected, when an area, a line or
    /// a segment gets another number.
    fn follow(&mut self, changed: &Item, number: u8) {
        let rename = |item: &Item| renumbered(item, changed, number);

        self.place.item = rename(&self.place.item);
        self.tree.rename(rename);
        for tab in &mut self.tabs {
            if let Content::Table(table) = &mut tab.content {
                table.rename_selected(|entry| Entry { item: rename(&entry.item), object: entry.object });
            }
        }
    }

    /// What the pane shows, wherever in the tree that was selected.
    fn item(&self) -> Item {
        self.place.item.found()
    }

    /// What the properties are about: the row selected in the table, or
    /// else the item the table belongs to.
    fn subject(&self) -> Item {
        let row = self.tabs.get(self.active_tab).and_then(Tab::selected);

        row.cloned().unwrap_or_else(|| self.item())
    }

    /// What the properties are about where several rows are selected. Two rows
    /// can stand for the same item, such as two objects of one device.
    fn subjects(&self) -> Vec<Item> {
        let mut seen = HashSet::new();
        let items = self.selection().into_iter().map(|entry| entry.item);
        let items: Vec<_> = items.filter(|item| seen.insert(item.clone())).collect();

        if items.len() > 1 { items } else { vec![self.subject()] }
    }

    /// What the user means by "delete". A row that stands for a group object
    /// shows the device of it, which is not what is meant there: the object
    /// is unlinked.
    fn deletion(&self, project: &AuthoredProject) -> Option<Action> {
        let rows = self.selection();
        if rows.iter().any(|entry| entry.object.is_some()) {
            return structure::unlinking(project, &stand_for(&rows), linked_here(&self.place.item));
        }

        let items = if rows.is_empty() { vec![self.item()] } else { stand_for(&rows) };
        items.iter().all(structure::can_be_deleted).then_some(Action::Delete(items))
    }

    fn deselect(&mut self) {
        for tab in &mut self.tabs {
            if let Content::Table(table) = &mut tab.content {
                table.deselect();
            }
        }
    }

    /// The rows that are selected in the table.
    fn selection(&self) -> Vec<Entry> {
        self.tabs.get(self.active_tab).map(Tab::selection).unwrap_or_default()
    }

    fn is_typing(&self) -> bool {
        self.tabs.iter().any(|tab| matches!(&tab.content, Content::Parameters(parameters) if parameters.is_typing()))
    }

    /// The parameters, where something is being typed into them.
    fn typed(&mut self) -> Option<&mut ParameterView> {
        self.tabs.iter_mut().find_map(|tab| match &mut tab.content {
            Content::Parameters(parameters) if parameters.is_typing() => Some(&mut **parameters),
            _ => None,
        })
    }

    /// The view of a planned download, where that is in front.
    fn plan(&self) -> Option<&PlanView> {
        match &self.tabs.get(self.active_tab)?.content {
            Content::Plan(plan) => Some(plan),
            _ => None,
        }
    }

    fn show_octets(&mut self, session: &Session, target: ShowOctets) {
        let memory = self.tabs.iter_mut().enumerate().find_map(|(index, tab)| match &mut tab.content {
            Content::Plan(plan) if plan.is_of_memory() => Some((index, plan)),
            _ => None,
        });

        if let Some((index, plan)) = memory {
            plan.go_to(session, target);
            self.active_tab = index;
        }
    }

    /// Show the memory of the device next to what was read from it.
    fn show_reading(&mut self, session: &Session) {
        for (index, tab) in self.tabs.iter_mut().enumerate() {
            if let Content::Plan(plan) = &mut tab.content {
                plan.compare_with_device(session);
                if plan.is_of_memory() {
                    self.active_tab = index;
                }
            }
        }
    }

    /// The way to the item from the top of the tree.
    fn path(&self) -> Vec<(Icon, String, Item)> {
        let nodes = path_to(&self.nodes, &self.place.item).unwrap_or_default();

        nodes.into_iter().map(|node| (node.icon, node.label.clone(), node.key.clone())).collect()
    }

    fn additions(&self, session: &Session) -> Vec<Addition> {
        let path = items_to(&self.nodes, &self.place.item);

        structure::additions(session, self.place.view, &path, &stand_for(&self.selection()))
    }
}

/// The group address whose linked objects the tables of `place` list.
fn linked_here(place: &Item) -> Option<&NetId> {
    if let Item::Net(net) = place { Some(net) } else { None }
}

fn stand_for(rows: &[Entry]) -> Vec<Item> {
    rows.iter().map(Entry::stands_for).collect()
}

/// The items from the top of the tree down to `item`.
fn items_to(nodes: &[Node<Item>], item: &Item) -> Vec<Item> {
    path_to(nodes, item).unwrap_or_default().into_iter().map(|node| node.key.clone()).collect()
}

/// What the user did in a pane.
enum PaneAction {
    /// Go to an item of the view the pane shows.
    Select(Item),
    /// Go to an item from a table, which may be in another view.
    Open(Item),
    Switch(View),
    LoadAgain,
    /// Mark octets in the memory of the device.
    ShowOctets(ShowOctets),
    /// Add something, or delete it.
    Change(Action),
    /// What was dropped onto something asks for this.
    Edit(Vec<(Item, Change)>),
    /// Ask for product files to import.
    Import,
    /// Do something with devices over the bus.
    Operate(Command),
    /// Read or write a group address.
    Access(NetId),
    /// Read and change what a device holds.
    LookInto(ProjectDeviceId),
    Split(Direction),
    Close,
}

impl From<Dropped> for PaneAction {
    fn from(dropped: Dropped) -> Self {
        match dropped {
            Dropped::Edit(edits) => Self::Edit(edits),
            Dropped::Add(addition) => Self::Change(Action::Add(addition)),
        }
    }
}

/// What the user is asked before anything else can be done.
enum Dialog {
    /// What is added is shown in the pane it was asked for in.
    Add(PaneId, AddForm),
    Delete {
        items: Vec<Item>,
        question: Question,
    },
    /// The edits do more than what is in sight: they take the protection of
    /// group addresses away, or change the addresses of devices.
    Agree {
        edits: Vec<(Item, Change)>,
        question: Question,
    },
    FixAddress(AddressForm),
    EnterKey(KeyForm),
    RemoveKey {
        key: EditableKey,
        question: Question,
    },
    RenewGroupKeys {
        nets: BTreeSet<NetId>,
        question: Question,
    },
    Keyring(KeyringForm),
    Certificates(CertificateForm),
    Operate {
        command: Command,
        question: Question,
    },
    CurrentAddress(CurrentAddressForm),
    /// The project was in need of keys when it was saved last, and has none.
    /// What was asked for would make up others.
    ReplaceKeys {
        wanted: NeedsKeys,
        question: Question,
    },
    /// The operations may need the interface that the monitor has.
    PauseMonitor {
        requests: Vec<OperationRequest>,
        interface: String,
    },
}

/// What to do about the monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MonitorAnswer {
    Pause,
    /// There is another interface for the operation, as the user knows.
    Leave,
    Cancel,
}

/// What saves the project, and with that makes the keys it lacks.
enum NeedsKeys {
    Save,
    Operate(Vec<OperationRequest>),
}

/// Why edits were not made.
enum Unmade {
    Problem(String),
    /// The user has to agree first.
    Asks(Question),
}

/// Make `edits`, each in the project that those before it leave. Where that
/// ends in an error, some of them may have been made.
fn make(session: &mut Session, edits: &[(Item, Change)], agreed: Option<&Question>) -> Result<Assessment, Unmade> {
    let before = session.editor().project().clone();
    let mut asks: Option<Question> = None;
    let mut last = Assessment::default();

    for (index, (item, change)) in edits.iter().enumerate() {
        let problem = |session: &Session, problem: String| {
            Unmade::Problem(match edits {
                [_] => problem,
                _ => format!("{}: {problem}", contents::label_of(session, item).1),
            })
        };

        let mut said = assess(session, item, change);
        if let Some(refusal) = said.refusal {
            return Err(problem(session, refusal));
        }

        // What there is to ask is only complete with the last edit.
        match (&mut asks, said.question.take()) {
            (Some(asks), Some(question)) => asks.merge(question),
            (asks @ None, question) => *asks = question,
            (Some(_), None) => {}
        }
        let is_last = index + 1 == edits.len();
        if let Some(question) = asks.take_if(|question| is_last && agreed != Some(question)) {
            return Err(Unmade::Asks(question));
        }

        properties::apply(session, item, change.clone(), &said.to_open).map_err(|error| problem(session, error))?;
        last = said;
    }

    Ok(if edits.len() == 1 { last } else { assess_all(session, &before) })
}

// ================================================================================
// The project
// ================================================================================

/// What the panel at the right has. One of them is open, and the other is a
/// line that opens it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Properties,
    Operations,
}

/// What came of something that the user asked for.
pub enum Message {
    Notice(String),
    Problem(String),
}

pub struct Workspace {
    session: Session,
    /// The revision of the project that the panes show.
    shown_revision: u64,
    /// When the panes began to show it, in seconds of the window.
    edited_at: f64,
    /// The language of the texts in the panes.
    shown_language: Language,
    shown_expert_mode: bool,
    /// The interface that the monitor lets nobody else use.
    monitored: Option<FoundInterface>,
    /// What starts once the monitor has given its interface back.
    held: Option<Vec<OperationRequest>>,
    /// What status and plans were asked for last, and at which revision.
    planned: Option<(u64, BTreeSet<ProjectDeviceId>)>,
    panes: BTreeMap<PaneId, Pane>,
    layout: Layout,
    /// The pane last clicked. The toolbar and the properties are about it.
    focused: PaneId,
    next_pane: PaneId,
    history: History,

    shows_properties: bool,
    /// Which of the two is open at the right.
    side: Side,
    operations: OperationsView,
    section: Section,
    form: Form,
    /// What several items have in common, until something changes. It is not
    /// worked out for each frame, since there can be a thousand of them.
    shared: Option<(Vec<Item>, Properties)>,
    /// Those of the item that the properties are about.
    keys: StoredKeys,
    keyrings: FilePicker<KeyringUse>,
    products: FilePicker<()>,
    certificate_images: FilePicker<()>,
    /// The line that devices were last added to.
    last_line: Option<SegmentRef>,

    /// What came of the last edit or save, until it is dismissed or the next
    /// one is made.
    message: Option<Message>,
    /// The names of the product packages that were said to be unreadable.
    unreadable_packages: Vec<String>,
    dialog: Option<Dialog>,
    /// The project was changed on disk while it has edits here, and the user
    /// has not said yet which of them to keep.
    is_changed_outside: bool,
    /// The button for an export to ETS was pressed. The window does that, as
    /// it goes on while another project is in front.
    wants_export: bool,
    had_focus: bool,

    /// The width of every tree, so that trees on top of each other line up.
    /// A narrow pane gives its tree less.
    tree_width: f32,
}

const MIN_TREE_WIDTH: f32 = 120.0;
/// What a page of the monitor gets of the height when it is opened.
const SHARE_OF_PAGE: f32 = 0.45;
/// The most of a pane that its tree takes.
const TREE_SHARE: f32 = 0.45;

/// How often to look what a running operation says.
const OPERATION_POLL: Duration = Duration::from_millis(100);
/// How long after the last edit, in seconds, the programming status is
/// calculated.
const STATUS_DELAY: f64 = 0.5;
/// How often to look whether a product package is read.
const PRODUCT_POLL: Duration = Duration::from_millis(100);

impl Workspace {
    pub fn new(mut session: Session) -> Self {
        session.settings_mut().language = Some(language().product_tag().to_owned());
        session.load_product_labels();
        session.load_vocabulary();
        session.load_catalog();

        // A keyring can only be imported while there are no edits, so this is
        // said right away. Saving reports what is wrong with a key store that
        // cannot be read.
        let has_lost_keys = session.has_lost_keys().unwrap_or(false);
        let project = session.editor().project();

        // A project without rooms has nothing to show under buildings yet.
        let first = if project.spaces.is_empty() { View::Topology } else { View::Buildings };
        let panes = [Pane::new(&session, first), Pane::new(&session, View::GroupAddresses)];

        let mut layout = Layout::new(0);
        layout.split(0, Direction::Below, 0.6, 1);

        Self {
            shown_revision: session.editor().revision(),
            edited_at: 0.0,
            shown_language: language(),
            shown_expert_mode: expert_mode(),
            monitored: None,
            held: None,
            planned: None,
            session,
            next_pane: panes.len(),
            panes: panes.into_iter().enumerate().collect(),
            layout,
            focused: 0,
            history: History::default(),
            shows_properties: true,
            side: Side::Properties,
            operations: OperationsView::default(),
            section: Section::Settings,
            form: Form::default(),
            shared: None,
            keys: StoredKeys::default(),
            keyrings: FilePicker::default(),
            products: FilePicker::default(),
            certificate_images: FilePicker::default(),
            last_line: None,
            unreadable_packages: Vec::new(),
            message: has_lost_keys.then(|| Message::Problem(texts().keys_are_lost.to_owned())),
            dialog: None,
            is_changed_outside: false,
            wants_export: false,
            had_focus: true,
            tree_width: 300.0,
        }
    }

    /// What comes of the file dialog, which a test has none of.
    #[cfg(test)]
    pub fn choose_keyring(&mut self, does: KeyringUse, file: PathBuf) {
        self.dialog = Some(Dialog::Keyring(KeyringForm::new(file, does)));
    }

    #[cfg(test)]
    pub fn choose_certificate_images(&mut self, context: &Context, files: Vec<PathBuf>) {
        let Some(Dialog::Certificates(form)) = &mut self.dialog else { panic!("the dialog is open") };
        form.read_files(context, files);
    }

    #[cfg(test)]
    pub fn session_mut(&mut self) -> &mut Session {
        &mut self.session
    }

    /// What was read from the device at `address` is not what it holds now.
    pub fn forget_readings(&mut self, address: IndividualAddress) {
        self.session.forget_readings(address);
    }

    pub fn session(&self) -> &Session {
        &self.session
    }

    /// What the panes show, for the project's tab in the window.
    pub fn summary(&self) -> String {
        let mut views: Vec<&str> = self.layout.panes().iter().map(|pane| self.panes[pane].place.view.label()).collect();
        views.dedup();

        views.join(", ")
    }

    /// Take what other threads have read, and show the project as it is now.
    fn refresh(&mut self, ui: &Ui) {
        self.look_for_outside_edits(ui);
        // Another question may have come up while the file was chosen.
        if self.dialog.is_none() {
            self.take_keyring_file();
        }
        // Nobody waits for them once the dialog is closed.
        if let Some(((), files)) = self.certificate_images.take()
            && let Some(Dialog::Certificates(form)) = &mut self.dialog
        {
            form.read_files(ui.ctx(), files);
        }
        if let Some(((), files)) = self.products.take() {
            self.import_products(files);
        }
        let has_status =
            matches!(self.session.editor_mut().poll_status(), StatusPoll::Calculated { .. } | StatusPoll::Failed);
        let has_news = self.session.poll_products() || has_status;

        let imports = self.session.take_imports();
        if !imports.is_empty() {
            let (report, has_failed) = import_report(&imports);
            self.message = Some(if has_failed { Message::Problem(report) } else { Message::Notice(report) });
        }

        if self.session.is_loading_products() {
            ui.ctx().request_repaint_after(PRODUCT_POLL);
        } else if has_news {
            // Said once, and again only if it is others.
            let unreadable = self.session.unreadable_packages();
            let names: Vec<_> = unreadable.iter().map(|package| package.name.clone()).collect();
            if names.iter().any(|name| !self.unreadable_packages.contains(name)) {
                let report = unreadable_report(&self.session, &unreadable);
                // It must not take the place of what is not read yet.
                self.message = Some(Message::Problem(match self.message.take() {
                    Some(Message::Problem(text) | Message::Notice(text)) => format!("{text}\n{report}"),
                    None => report,
                }));
            }
            self.unreadable_packages = names;
        }

        let revision = self.session.editor().revision();
        let is_translated = std::mem::replace(&mut self.shown_language, language()) != language();
        let has_other_tabs = std::mem::replace(&mut self.shown_expert_mode, expert_mode()) != expert_mode();
        if revision == self.shown_revision && !has_news && !is_translated && !has_other_tabs {
            return;
        }
        self.shared = None;

        if revision != self.shown_revision {
            self.shown_revision = revision;
            self.edited_at = ui.input(|input| input.time);
            self.session.load_product_labels();
        }

        if is_translated {
            self.translate_products();
            self.operations.translate();
        }

        let places: Vec<Item> = self.panes.values().map(Pane::item).collect();
        for item in &places {
            self.prepare(item);
        }

        for pane in self.panes.values_mut() {
            pane.refresh(&self.session);
        }
    }

    /// Have the programming status calculated once the project has changed,
    /// and with it the downloads planned that are in sight.
    fn calculate_status(&mut self, ui: &Ui) {
        // It would find the records changed under it. The end of the operation
        // makes up for it.
        if self.has_running_operation() {
            return;
        }

        let wanted = expert::devices(self.panes.values().filter_map(Pane::plan));
        let status = self.session.editor().status();

        if status.is_some_and(|status| status.error.is_none()) {
            ui.ctx().request_repaint_after(PRODUCT_POLL);
            return;
        }

        // What failed is not tried again until something is different.
        let request = (self.session.editor().revision(), wanted);
        let is_planned = request.1.iter().all(|id| self.session.editor().download_plan(id).is_some());
        // One that failed counts as well. An edit forgets it.
        let has_answer = self.session.editor().has_programming_status() || self.session.editor().status().is_some();
        let is_known = is_planned && has_answer;
        if is_known || self.planned.as_ref() == Some(&request) {
            return;
        }

        // Somebody looks at a plan and waits for it. The status can wait until
        // a series of edits is over: it is about every device.
        let is_due_in = self.edited_at + STATUS_DELAY - ui.input(|input| input.time);
        if is_planned && is_due_in > 0.0 {
            ui.ctx().request_repaint_after(Duration::from_secs_f64(is_due_in));
            return;
        }

        self.session.plan_downloads_of(request.1.iter().cloned());
        self.session.refresh_status();
        self.planned = Some(request);
        ui.ctx().request_repaint_after(PRODUCT_POLL);
    }

    /// Have ready what a pane needs to show `item`: for a device, its
    /// product, which is loaded on another thread.
    fn prepare(&mut self, item: &Item) {
        let Item::Device(id) = item else { return };

        // One that failed waits for the user, or it would fail forever.
        if self.session.device_load(id) == DeviceLoad::Closed
            && let Err(error) = self.session.load_device(id)
        {
            self.message = Some(Message::Problem(error_message(&error)));
        }

        self.session.editor_mut().ensure_com_objects(id);
    }

    /// Have the products of `items` ready one after the other, a few at a time:
    /// each is read on a thread of its own, and there can be hundreds.
    fn prepare_some(&mut self, items: &[Item]) {
        const AT_ONCE: usize = 4;

        let state = |item: &Item| if let Item::Device(id) = item { Some(self.session.device_load(id)) } else { None };
        let loading = items.iter().filter(|item| state(item) == Some(DeviceLoad::Loading)).count();
        let closed = items.iter().filter(|item| state(item) == Some(DeviceLoad::Closed));
        let next: Vec<_> = closed.take(AT_ONCE.saturating_sub(loading)).cloned().collect();

        for item in &next {
            self.prepare(item);
        }
    }

    /// Products follow the language of the window where the project names
    /// none.
    fn translate_products(&mut self) {
        let tag = language().product_tag();
        self.session.settings_mut().language = Some(tag.to_owned());

        if self.session.editor().project().language.is_none()
            && let Err(error) = self.session.editor_mut().show_products_in(Some(tag))
        {
            self.message = Some(Message::Problem(error_message(&error)));
        }
    }

    // ================================================================================
    // Editing
    // ================================================================================

    /// Whether there is anything to save, a half-typed text included.
    pub fn has_unsaved_edits(&self) -> bool {
        self.session.editor().has_unsaved_edits() || self.form.is_typing() || self.panes.values().any(Pane::is_typing)
    }

    /// Make an edit of what is still being typed, before anything that
    /// leaves the field or needs the whole project. Returns whether the
    /// project has it all now: there can be a question to answer first.
    pub fn finish_typing(&mut self) -> bool {
        if let Some((items, change)) = self.form.take() {
            self.edit_each(items, change);
        }

        let typed: Vec<_> = self
            .panes
            .values_mut()
            .filter_map(|pane| {
                let change = pane.typed()?.take()?;

                Some((pane.item(), change))
            })
            .collect();
        for (item, change) in typed {
            self.edit_or_explain(&item, change);
        }

        !matches!(self.dialog, Some(Dialog::Agree { .. }))
    }

    /// Make an edit of what was typed, or say why it is none.
    fn edit_or_explain(&mut self, item: &Item, change: Result<Change, String>) {
        match change {
            Ok(change) => self.edit(item, change, None),
            Err(problem) => self.message = Some(Message::Problem(problem)),
        }
    }

    fn edit(&mut self, item: &Item, change: Change, agreed: Option<&Question>) {
        self.edit_all(vec![(item.clone(), change)], agreed);
    }

    /// Make the same edit to several items. Those that it makes no difference
    /// to are left out, so that they are neither counted nor in the way.
    fn edit_each(&mut self, items: Vec<Item>, change: Change) {
        let items = if items.len() > 1 { changed_by(&self.session, items, &change) } else { items };

        self.edit_all(items.into_iter().map(|item| (item, change.clone())).collect(), None);
    }

    /// Make edits as one step, or ask first. `agreed` is the question that the
    /// user has said yes to. It is asked again if the project has changed so
    /// much in the meantime that it would be another one.
    fn edit_all(&mut self, edits: Vec<(Item, Change)>, agreed: Option<&Question>) {
        // One names its step itself, and better than it could be named here.
        let made = match edits.as_slice() {
            [] => return,
            [_] => make(&mut self.session, &edits, agreed),
            _ => {
                let is_move = edits.iter().all(|(_, change)| {
                    matches!(change, Change::Room(_) | Change::Place(_) | Change::Parent(_) | Change::TradeParent(_))
                });
                let label = if is_move { texts().moved_named } else { texts().changed_named };
                let label = label(&(texts().entries)(edits.len()));

                self.session.in_one_step(label, |session| make(session, &edits, agreed))
            }
        };

        self.message = match made {
            Ok(said) => {
                self.follow_numbers(&edits);
                said.problem.map(Message::Problem).or(said.notice.map(Message::Notice))
            }
            Err(Unmade::Problem(problem)) => Some(Message::Problem(problem)),
            Err(Unmade::Asks(question)) => {
                self.dialog = Some(Dialog::Agree { edits, question });
                return;
            }
        };
    }

    fn follow_numbers(&mut self, edits: &[(Item, Change)]) {
        for (item, change) in edits {
            if let Change::Text(TextField::Number, text) = change
                && let Ok(number) = text.trim().parse()
            {
                self.panes.values_mut().for_each(|pane| pane.follow(item, number));
            }
        }
    }

    /// Returns whether the project is saved now. It is not while the user is
    /// asked about its keys.
    pub fn save(&mut self) -> bool {
        if !self.finish_typing() {
            return false;
        }
        if self.has_lost_keys() {
            self.ask_about_keys(NeedsKeys::Save);
            return false;
        }

        self.save_with_new_keys()
    }

    /// An error is left to the save that follows, which runs into it as well
    /// and reports it.
    fn has_lost_keys(&self) -> bool {
        self.session.has_lost_keys().unwrap_or(false)
    }

    fn ask_about_keys(&mut self, wanted: NeedsKeys) {
        let question = Question {
            title: texts().replaces_keys.to_owned(),
            reasons: vec![Reason { text: texts().new_keys_do_not_fit.to_owned(), list: Vec::new() }],
            yes: texts().make_new_keys,
        };

        self.dialog = Some(Dialog::ReplaceKeys { wanted, question });
    }

    fn save_with_new_keys(&mut self) -> bool {
        match self.session.save() {
            Ok(()) => {
                // It makes the keys that are missing.
                self.keys_changed();
                self.message = self.session.editor_mut().take_notice().map(Message::Notice);
                true
            }
            Err(error) => {
                self.message = Some(Message::Problem((texts().not_saved)(&error_message(&error))));
                false
            }
        }
    }

    fn undo(&mut self) {
        if !self.finish_typing() {
            return;
        }

        self.step(ProjectEditor::undo);
    }

    fn redo(&mut self) {
        if !self.finish_typing() {
            return;
        }

        self.step(ProjectEditor::redo);
    }

    /// Go through the history. There is no question here, since the way back
    /// is one key away, but what loses its protection is named.
    fn step(&mut self, step: impl FnOnce(&mut ProjectEditor) -> zweidraehte_editor::Result<Option<String>>) {
        let before = self.session.editor().project().clone();

        self.message = match step(self.session.editor_mut()) {
            Ok(_) => {
                let said = assess_step(&self.session, &before);
                said.problem.map(Message::Problem).or(said.notice.map(Message::Notice))
            }
            Err(error) => Some(Message::Problem(error_message(&error))),
        };
    }

    /// Whoever edits the file in another program comes back to this window
    /// afterwards, so that is when to look. An operation writes the file
    /// itself, and keeps the project here up to date with it.
    fn look_for_outside_edits(&mut self, ui: &Ui) {
        let has_focus = ui.input(|input| input.focused);
        let is_back = has_focus && !self.had_focus;
        self.had_focus = has_focus;
        if is_back {
            self.keys_changed();
        }

        if !is_back || self.session.running().is_some() || !self.session.editor().saved_source_changed() {
            return;
        }

        if self.has_unsaved_edits() {
            self.is_changed_outside = true;
        } else {
            self.reload();
        }
    }

    /// Show the project as it is on disk, without the edits made here.
    fn reload(&mut self) {
        match ProjectEditor::open(self.session.editor().path()) {
            Ok(fresh) => {
                self.session.editor_mut().replace(fresh);
                self.keys.forget();
                self.is_changed_outside = false;
                self.message = Some(Message::Notice(texts().was_read_again.into()));
            }
            Err(error) => {
                let reason = error_message(&error);
                self.message = Some(Message::Problem((texts().cannot_read_again)(&reason)));
            }
        }
    }

    // ================================================================================
    // Settings and keys that need a dialog
    // ================================================================================

    /// Do what was asked for among the properties.
    fn answer(&mut self, ui: &Ui, items: Vec<Item>, request: Request) {
        // An edit comes after what was typed before it. Anything else needs a
        // project without half an edit in it.
        if let Request::Edit(change) = request {
            return self.edit_each(items, change);
        }
        if !self.finish_typing() {
            return;
        }
        if request == Request::RenewGroupKeys {
            return self.ask_about_group_keys(&items);
        }
        // The other dialogs are only offered for one item.
        let [item] = items.as_slice() else { return };

        match request {
            Request::Edit(_) | Request::RenewGroupKeys => {}
            Request::Add(addition) => self.change(self.focused, Action::Add(addition)),
            Request::FixAddress => self.dialog = Some(Dialog::FixAddress(AddressForm::new(item.clone()))),
            Request::EnterKey { key, replaces } => {
                self.dialog = KeyForm::new(&self.session, item, key, replaces).map(Dialog::EnterKey);
            }
            Request::RemoveKey(key) => {
                let question = removal_question(&self.session, item, &key);
                self.dialog = question.map(|question| Dialog::RemoveKey { key, question });
            }
            Request::Keyring(does) => {
                if let Some(problem) = self.pick_keyring(ui, does) {
                    self.message = Some(problem);
                }
            }
            Request::AddCertificates => match CertificateForm::new(&self.session) {
                Ok(form) => self.dialog = Some(Dialog::Certificates(form)),
                Err(problem) => self.message = Some(Message::Problem(problem)),
            },
        }
    }

    /// Show the keys as they are now. They are no part of the project's source,
    /// so its revision does not tell.
    fn keys_changed(&mut self) {
        self.keys.forget();
        self.shared = None;

        for pane in self.panes.values_mut() {
            pane.refresh(&self.session);
        }
    }

    fn pick_certificate_images(&mut self, ui: &Ui) {
        let dialog = AsyncFileDialog::new()
            .set_title(texts().from_images)
            .add_filter(texts().image_files, &IMAGE_FILES)
            .pick_files();

        self.certificate_images.show_for_several(ui.ctx(), (), dialog);
    }

    /// Ask which file to read the keys from, or to write them to. Returns why
    /// that is not possible now.
    pub fn pick_keyring(&mut self, ui: &Ui, does: KeyringUse) -> Option<Message> {
        // The keys belong to the project as it is on disk.
        if self.session.editor().has_unsaved_edits() {
            return Some(Message::Problem(texts().save_before_keyring.to_owned()));
        }

        let dialog = AsyncFileDialog::new().add_filter(texts().keyring, &["knxkeys"]);
        match does {
            KeyringUse::Import => {
                let dialog = dialog.set_title(texts().import_keyring).pick_file();
                self.keyrings.show(ui.ctx(), does, dialog);
            }
            KeyringUse::Export => {
                let name = format!("{}.knxkeys", project_name(self.session.editor().path()));
                let dialog = dialog.set_title(texts().export_keyring).set_file_name(name).save_file();
                self.keyrings.show(ui.ctx(), does, dialog);
            }
        }

        None
    }

    fn take_keyring_file(&mut self) {
        if let Some((does, files)) = self.keyrings.take()
            && let Some(file) = files.into_iter().next()
        {
            self.dialog = Some(Dialog::Keyring(KeyringForm::new(file, does)));
        }
    }

    /// Go on with the import or export of a keyring while the project itself is
    /// not on screen. Returns what came of it.
    pub fn exchange_keyring(&mut self, ui: &Ui) -> Option<Message> {
        if self.dialog.is_none() {
            self.take_keyring_file();
        }

        // Another dialog waits until the project is in front again.
        match self.dialog.take() {
            Some(Dialog::Keyring(form)) => self.show_keyring_form(ui, form),
            other => {
                self.dialog = other;
                None
            }
        }
    }

    /// Returns what came of it, once it is done.
    fn show_keyring_form(&mut self, ui: &Ui, mut form: KeyringForm) -> Option<Message> {
        let done = match form.show(ui) {
            Some(true) => form.apply(&mut self.session),
            Some(false) => return None,
            None => None,
        };

        match done {
            Some(done) => {
                self.keys_changed();
                Some(Message::Notice(done))
            }
            None => {
                self.dialog = Some(Dialog::Keyring(form));
                None
            }
        }
    }

    /// Store the key that was typed. A certificate also says which device it
    /// is of, where the project does not know that.
    fn store_key(&mut self, mut form: KeyForm) {
        let serial = form.new_serial(&self.session);
        if !form.store(&mut self.session) {
            self.dialog = Some(Dialog::EnterKey(form));
            return;
        }

        self.keys_changed();
        self.message = None;
        if let Some((device, serial)) = serial {
            self.edit(&device, Change::Text(TextField::SerialNumber, serial), None);
        }
        if let Some(key) = form.replaced_key() {
            self.offer_new_key(key);
        }
    }

    /// Offer to program the devices that share `key`, which is a new one.
    fn offer_new_key(&mut self, key: &EditableKey) {
        let consequences = match key {
            EditableKey::GroupKey { net, .. } => {
                Consequences::of_group_keys(&self.session, &BTreeSet::from([net.clone()]))
            }
            EditableKey::BackboneKey => Consequences::of_backbone_key(&self.session),
            // No other key is shared by devices.
            _ => return,
        };

        match consequences {
            Ok(mut consequences) => {
                if let Some(command) = consequences.command.take() {
                    self.dialog = Some(Dialog::Operate { command, question: consequences.after() });
                }
            }
            Err(problem) => self.message = Some(Message::Problem(problem)),
        }
    }

    fn ask_about_group_keys(&mut self, items: &[Item]) {
        let nets = secured_nets(&self.session, items);
        if nets.is_empty() {
            return;
        }

        match Consequences::of_group_keys(&self.session, &nets) {
            Ok(consequences) => {
                let question = consequences.before(nets.len());
                self.dialog = Some(Dialog::RenewGroupKeys { nets, question });
            }
            Err(problem) => self.message = Some(Message::Problem(problem)),
        }
    }

    /// Give `nets` new keys, and program the devices that have the old ones.
    fn renew_group_keys(&mut self, nets: &BTreeSet<NetId>) {
        // The keys belong to the project as it is on disk. Saving it may ask for
        // something itself, and nothing is replaced then.
        if !self.save() {
            return;
        }

        // What has to be programmed is found out first: once the keys are
        // replaced, an error would leave them there with nothing to follow.
        let renewed = Consequences::of_group_keys(&self.session, nets).and_then(|consequences| {
            let editor = self.session.editor_mut();
            editor.renew_group_keys(nets).map_err(|error| error_message(&error))?;

            Ok(consequences.command)
        });

        self.keys_changed();
        match renewed {
            Ok(Some(command)) => self.enqueue(command.requests(None)),
            Ok(None) => self.message = Some(Message::Notice((texts().replaced_group_keys)(nets.len()))),
            Err(problem) => self.message = Some(Message::Problem(problem)),
        }
    }

    fn remove_key(&mut self, key: &EditableKey) {
        let removed = self.session.editor_mut().remove_key(key);

        self.keys_changed();
        self.message = removed.err().map(|error| Message::Problem(error_message(&error)));
    }

    // ================================================================================
    // Adding and deleting
    // ================================================================================

    fn change(&mut self, pane: PaneId, action: Action) {
        if !self.finish_typing() {
            return;
        }

        match action {
            Action::Add(addition) => {
                let addition = self.with_place(addition);
                self.dialog = Some(Dialog::Add(pane, AddForm::new(&self.session, addition)));
            }
            Action::Delete(items) => {
                if let Some(obstacle) = structure::obstacle_among(&self.session, &items) {
                    self.message = Some(Message::Problem(obstacle));
                    return;
                }

                match structure::deletion_question(&self.session, &items) {
                    Some(question) => self.dialog = Some(Dialog::Delete { items, question }),
                    None => self.delete(&items),
                }
            }
            Action::Unlink(links) => {
                let edits = links.into_iter().map(|(object, nets)| (object, Change::Unlink(nets)));
                self.edit_all(edits.collect(), None);
            }
        }
    }

    /// Where devices go that were asked for without saying so: to the line that
    /// the room says, or that a pane shows, or else where the last ones went. A
    /// room is only filled in where a pane shows one.
    fn with_place(&self, mut addition: Addition) -> Addition {
        let Addition::Devices(devices) = &mut addition else { return addition };
        let project = self.session.editor().project();

        let others = self.layout.panes().into_iter().filter(|pane| *pane != self.focused);
        let paths: Vec<_> = std::iter::once(self.focused)
            .chain(others)
            .map(|pane| &self.panes[&pane])
            .map(|pane| (pane.place.view, items_to(&pane.nodes, &pane.place.item)))
            .collect();

        if devices.room.is_none() && !devices.products.is_empty() {
            let room_of = |item: &Item| if let Item::Space(room) = item { Some(room.clone()) } else { None };
            devices.room = paths.iter().find_map(|(_, path)| path.iter().rev().find_map(room_of));
        }
        // Whoever adds to the devices without a line wants another one of them.
        let is_without_line = paths.first().is_some_and(|(_, path)| path.contains(&Item::NoLine));
        if devices.at.is_none() && !is_without_line {
            let line_of = |item: &Item| if let Item::Segment(at) = item { Some(*at) } else { None };
            let shown = paths.iter().find_map(|(_, path)| path.iter().rev().find_map(line_of));
            let first = || segments(project).first().map(|(_, at)| *at);

            let of_room = devices.room.as_ref().and_then(|room| default_line(project, room));
            devices.at =
                of_room.or(shown).or(self.last_line).filter(|at| project.segment(*at).is_some()).or_else(first);
        }

        addition
    }

    fn pick_products(&mut self, ui: &Ui) {
        let dialog = AsyncFileDialog::new()
            .set_title(texts().import_products)
            .add_filter(texts().product_files, &["knxprod"])
            .pick_files();

        self.products.show_for_several(ui.ctx(), (), dialog);
    }

    /// Copy the packages in `files` into the project directory. That is no edit
    /// of the project, so it is not undone.
    pub fn import_products(&mut self, files: Vec<PathBuf>) {
        self.session.import_packages(files);
    }

    fn delete(&mut self, items: &[Item]) {
        let before = self.session.editor().project().clone();

        self.message = Some(match structure::delete(&mut self.session, items) {
            Ok(done) => {
                let said = assess_step(&self.session, &before);

                match (said.problem, said.notice) {
                    (Some(problem), _) => Message::Problem(format!("{done}\n{problem}")),
                    (None, Some(notice)) => Message::Notice(format!("{done}\n{notice}")),
                    (None, None) => Message::Notice(done),
                }
            }
            Err(problem) => Message::Problem(problem),
        });
    }

    fn show_dialog(&mut self, ui: &mut Ui) {
        match self.dialog.take() {
            Some(Dialog::Add(pane, mut form)) => {
                let answer = form.show(ui, &mut self.session);
                if answer == Some(false) {
                    return;
                }

                if answer == Some(true)
                    && let Some(item) = form.apply(&mut self.session)
                {
                    self.message = None;
                    self.last_line = form.line().or(self.last_line);
                    self.refresh(ui);

                    // Whoever adds from the catalogue may go on with that.
                    let view = self.panes[&pane].place.view;
                    if view == View::Catalog {
                        let done = self.session.editor().undo_label().map(str::to_owned);
                        self.message = done.map(Message::Notice);
                        return;
                    }
                    return self.go_to(pane, Place { view, item });
                }

                self.dialog = Some(Dialog::Add(pane, form));
            }

            Some(Dialog::Delete { items, question }) => match ask(ui, &question) {
                Some(true) => self.delete(&items),
                Some(false) => {}
                None => self.dialog = Some(Dialog::Delete { items, question }),
            },

            Some(Dialog::Agree { edits, question }) => match ask(ui, &question) {
                Some(true) => self.edit_all(edits, Some(&question)),
                Some(false) => {}
                None => self.dialog = Some(Dialog::Agree { edits, question }),
            },

            Some(Dialog::FixAddress(mut form)) => match (form.show(ui), form.assignment()) {
                (Some(true), Ok(assignment)) => self.edit(&form.item, Change::Assignment(assignment), None),
                (Some(false), _) => {}
                _ => self.dialog = Some(Dialog::FixAddress(form)),
            },

            Some(Dialog::EnterKey(mut form)) => match form.show(ui, &self.session) {
                Some(true) => self.store_key(form),
                Some(false) => {}
                None => self.dialog = Some(Dialog::EnterKey(form)),
            },

            Some(Dialog::RemoveKey { key, question }) => match ask(ui, &question) {
                Some(true) => self.remove_key(&key),
                Some(false) => {}
                None => self.dialog = Some(Dialog::RemoveKey { key, question }),
            },

            Some(Dialog::RenewGroupKeys { nets, question }) => match ask(ui, &question) {
                Some(true) => self.renew_group_keys(&nets),
                Some(false) => {}
                None => self.dialog = Some(Dialog::RenewGroupKeys { nets, question }),
            },

            Some(Dialog::Keyring(form)) => {
                if let Some(done) = self.show_keyring_form(ui, form) {
                    self.message = Some(done);
                }
            }

            Some(Dialog::Certificates(mut form)) => {
                match form.show(ui, &self.session) {
                    Some(false) => return,
                    Some(true) => {
                        if let Some(done) = form.store(&mut self.session) {
                            self.keys_changed();
                            self.message = Some(Message::Notice(done));
                            return;
                        }
                    }
                    None => {}
                }

                if form.takes_files() {
                    self.pick_certificate_images(ui);
                }
                self.dialog = Some(Dialog::Certificates(form));
            }

            Some(Dialog::Operate { command, question }) => match ask(ui, &question) {
                Some(true) => self.enqueue(command.requests(None)),
                Some(false) => {}
                None => self.dialog = Some(Dialog::Operate { command, question }),
            },

            Some(Dialog::CurrentAddress(mut form)) => match (form.show(ui), form.address()) {
                (Some(true), Ok(address)) => self.enqueue(form.command.requests(Some(address))),
                (Some(false), _) => {}
                _ => self.dialog = Some(Dialog::CurrentAddress(form)),
            },

            Some(Dialog::ReplaceKeys { wanted, question }) => match (ask(ui, &question), wanted) {
                (Some(true), NeedsKeys::Save) => {
                    self.save_with_new_keys();
                }
                (Some(true), NeedsKeys::Operate(requests)) => self.enqueue_with_new_keys(requests),
                (Some(false), _) => {}
                (None, wanted) => self.dialog = Some(Dialog::ReplaceKeys { wanted, question }),
            },

            Some(Dialog::PauseMonitor { requests, interface }) => {
                let heading = Heading {
                    id: "monitor",
                    icon: icons::MONITOR.glyph,
                    title: texts().monitor_in_the_way,
                    width: dialog::WIDTH,
                };
                let choices = [
                    Choice::new(texts().monitor_pause, MonitorAnswer::Pause),
                    Choice::new(texts().monitor_leave, MonitorAnswer::Leave),
                ];
                let answer = dialog::show(ui, &heading, &choices, MonitorAnswer::Cancel, |ui| {
                    ui.add(Label::new((texts().monitor_occupies)(&interface)).wrap());
                });

                match answer {
                    Some(MonitorAnswer::Pause) => {
                        self.held = Some(requests);
                        self.message = Some(Message::Notice(texts().monitor_is_leaving.into()));
                    }
                    Some(MonitorAnswer::Leave) => self.begin(requests),
                    Some(MonitorAnswer::Cancel) => {}
                    None => self.dialog = Some(Dialog::PauseMonitor { requests, interface }),
                }
            }

            None => {}
        }
    }

    // ================================================================================
    // Operations on the bus
    // ================================================================================

    /// Do `command`, or ask first what it needs to know.
    fn operate(&mut self, command: Command) {
        if !self.finish_typing() {
            return;
        }

        if command.overwrites_address_of().is_some() {
            self.dialog = Some(Dialog::CurrentAddress(CurrentAddressForm::new(&self.session, command)));
        } else if let Some(question) = command.question(&self.session) {
            self.dialog = Some(Dialog::Operate { command, question });
        } else {
            self.enqueue(command.requests(None));
        }
    }

    fn enqueue(&mut self, requests: Vec<OperationRequest>) {
        if self.has_lost_keys() {
            self.ask_about_keys(NeedsKeys::Operate(requests));
        } else {
            self.enqueue_with_new_keys(requests);
        }
    }

    fn enqueue_with_new_keys(&mut self, requests: Vec<OperationRequest>) {
        if let Some(held) = &mut self.held {
            held.extend(requests);
            return;
        }

        let monitored = self.monitored.as_ref().filter(|found| self.session.settings().interface.may_use(found));

        match monitored {
            Some(found) => self.dialog = Some(Dialog::PauseMonitor { requests, interface: name_of(found) }),
            None => self.begin(requests),
        }
    }

    /// Agree with `monitor` on who has the interface. This is called with every
    /// frame, whether the project is in front or not.
    pub fn share_interface(&mut self, monitor: &mut Monitor, context: &Context) {
        self.monitored = monitor.occupied().cloned();
        let Some(requests) = self.held.take() else { return };

        monitor.pause();
        if monitor.is_running() {
            // It has to be left properly first, which takes a moment.
            self.held = Some(requests);
            context.request_repaint_after(OPERATION_POLL);
        } else {
            self.begin(requests);
        }
    }

    /// Whether the monitor has to leave the interface alone.
    pub fn needs_interface(&self) -> bool {
        self.held.is_some() || self.has_running_operation()
    }

    /// Whether an operation that is under way may use `interface`.
    pub fn may_operate_through(&self, interface: &FoundInterface) -> bool {
        self.needs_interface() && self.session.settings().interface.may_use(interface)
    }

    fn begin(&mut self, requests: Vec<OperationRequest>) {
        self.message = None;

        // An operation works on the project as it is on disk, so it is saved
        // first. Where that fails none of them can start.
        if let Err(error) = self.session.enqueue_all(requests) {
            self.message = Some(Message::Problem((texts().not_saved)(&error_message(&error))));
            return;
        }

        self.after_operation_save();
        self.show_operations();
    }

    /// A save makes the keys that are missing, and may have something to say.
    fn after_operation_save(&mut self) {
        self.keys_changed();
        if let Some(notice) = self.session.editor_mut().take_notice() {
            self.message = Some(Message::Notice(notice));
        }
    }

    fn show_operations(&mut self) {
        // What is being typed into the properties would be out of sight.
        if self.finish_typing() {
            self.side = Side::Operations;
            self.shows_properties = true;
        }
    }

    /// Take what the running operation has to say. The queue goes on while
    /// another project is in front, so this is not left to [`Self::show`].
    pub fn poll_operations(&mut self, context: &Context) {
        if self.session.poll_operations() == OperationPoll::Finished {
            self.after_operation_save();
        }

        // Nothing goes on before the question is answered.
        if self.operations.has_new_question(&self.session) {
            self.show_operations();
        }

        if self.has_running_operation() {
            context.request_repaint_after(OPERATION_POLL);
        }
    }

    pub fn has_running_operation(&self) -> bool {
        self.session.running().is_some()
    }

    pub fn waits_for_answer(&self) -> bool {
        self.operations.overview(&self.session).is_asking
    }

    /// Give the parameters of a device the values that were read from it.
    fn take_over(&mut self, id: OperationId) {
        self.message = match self.session.take_over_read(id) {
            Ok(done) => {
                done.map(|done| (texts().took_over)(done.taken, done.unshown, done.unread)).map(Message::Notice)
            }
            Err(error) => Some(Message::Problem(error_message(&error))),
        };
    }

    // ================================================================================
    // Splitting and closing panes
    // ================================================================================

    fn split(&mut self, pane: PaneId, direction: Direction) {
        let new = self.next_pane;
        self.next_pane += 1;

        // A view that is not on screen yet is most likely what the room is
        // for, unless it is a page of the monitor. With all of them there, show
        // the same place twice.
        let present = &self.panes[&pane].place;
        let mut others = View::ALL.into_iter().filter(|view| !matches!(view, View::Page(_)));
        let place = match (others.find(|view| self.pane_with(*view).is_none()), present.view) {
            (Some(view), _) => Place::start(view),
            (None, View::Page(_)) => Place::start(View::Monitor),
            (None, _) => present.clone(),
        };

        let mut added = Pane::new(&self.session, place.view);
        added.go_to(&self.session, place);

        self.panes.insert(new, added);
        self.layout.split(pane, direction, 0.5, new);
        self.focused = new;
    }

    fn pane_with(&self, view: View) -> Option<PaneId> {
        self.layout.panes().into_iter().find(|pane| self.panes[pane].place.view == view)
    }

    /// Show `page` in a pane, a new one unless there is one already.
    pub fn open_page(&mut self, page: Page) {
        if let Some(pane) = self.pane_with(View::Page(page)) {
            self.focused = pane;
            return;
        }

        let new = self.next_pane;
        self.next_pane += 1;
        self.panes.insert(new, Pane::new(&self.session, View::Page(page)));

        // Its tables need the width, and what it was opened from stays where it
        // is. Three on top of each other would all be too low.
        match Page::ALL.into_iter().find_map(|other| self.pane_with(View::Page(other))) {
            Some(other) => self.layout.split(other, Direction::Beside, 0.5, new),
            None => self.layout.put_below(new, SHARE_OF_PAGE),
        }
        self.focused = new;
    }

    /// The last pane stays.
    fn close(&mut self, pane: PaneId) {
        self.finish_typing();
        self.layout.close(pane);
        let left = self.layout.panes();

        if !left.contains(&pane) {
            self.panes.remove(&pane);
            self.history.forget(pane);
        }

        if !left.contains(&self.focused) {
            self.focused = left[0];
        }
    }

    fn close_others(&mut self) {
        for pane in self.layout.panes() {
            if pane != self.focused {
                self.close(pane);
            }
        }
    }

    // ================================================================================
    // Moving around
    // ================================================================================

    fn go_to(&mut self, pane: PaneId, place: Place) {
        self.history.record(pane, self.panes[&pane].place.clone(), place.clone());
        self.move_to(pane, place);
    }

    fn move_to(&mut self, pane: PaneId, place: Place) {
        // There is one of each page. The way back can lead to one that is open
        // in another pane by now.
        if let View::Page(page) = place.view
            && self.pane_with(place.view).is_some_and(|other| other != pane)
        {
            return self.open_page(page);
        }

        // The pane forgets what is typed in it when it leaves the place.
        self.finish_typing();
        self.focused = pane;
        self.prepare(&place.item.found());

        if let Some(pane) = self.panes.get_mut(&pane) {
            pane.go_to(&self.session, place);
        }
    }

    fn go_back(&mut self) {
        while let Some((pane, place)) = self.history.back() {
            if let Some(place) = self.still_there(place) {
                return self.move_to(pane, place);
            }
        }
    }

    fn go_forward(&mut self) {
        while let Some((pane, place)) = self.history.forward() {
            if let Some(place) = self.still_there(place) {
                return self.move_to(pane, place);
            }
        }
    }

    /// Where what was visited is now, if it is still in the project. What has
    /// left a search folder is where it belongs.
    fn still_there(&self, place: Place) -> Option<Place> {
        if !place.view.is_offered() {
            return None;
        }

        let nodes = contents::tree(&self.session, place.view);
        let found = place.item.found();

        [place.item, found]
            .into_iter()
            .find(|item| path_to(&nodes, item).is_some())
            .map(|item| Place { view: place.view, item })
    }

    /// Go to `item`, found outside of the project.
    pub fn show_item(&mut self, item: Item) {
        self.open(self.focused, item);
    }

    /// Go to `item` in the pane itself if its view has it, else in the first
    /// pane that has it, else in the pane itself after switching to a view
    /// that has it.
    fn open(&mut self, pane: PaneId, item: Item) {
        // An object leads to the net it sends to.
        let item = match item {
            Item::Object(id, number) => {
                let project = self.session.editor().project();
                let device = project.devices.get(&id);
                let net = device.and_then(|device| linked_nets(project, device, number).first().copied());

                let Some(net) = net else { return };
                Item::Net(net.id.clone())
            }
            Item::FunctionPoint(function, index) => {
                let functions = &self.session.editor().project().functions;
                let Some(point) = functions.get(&function).and_then(|function| function.points.get(index)) else {
                    return;
                };
                Item::Net(point.net.clone())
            }
            // These are in the table alone, and there is nothing in them.
            Item::Product(_) | Item::Task(_) | Item::Interface(..) | Item::AdditionalAddress(..) => return,
            Item::Certificate(key) => {
                let Some(device) = device_of(self.session.editor().project(), &key) else { return };
                Item::Device(device.clone())
            }
            // From the table of a search folder it goes on in that folder.
            Item::Device(id) if self.panes[&pane].place.item == Item::Outdated => {
                let listed = Item::OutdatedDevice(id.clone());
                let is_listed = path_to(&self.panes[&pane].nodes, &listed).is_some();

                if is_listed { listed } else { Item::Device(id) }
            }
            item => item,
        };

        // The monitor stays where it is, if there is a pane for the project.
        let pane = match self.panes[&pane].place.view {
            view if view.is_of_monitor() => {
                let is_of_project = |other: &PaneId| !self.panes[other].place.view.is_of_monitor();

                self.layout.panes().into_iter().find(is_of_project).unwrap_or(pane)
            }
            _ => pane,
        };

        let has_item = |pane: &PaneId| path_to(&self.panes[pane].nodes, &item).is_some();
        let others = self.layout.panes().into_iter().filter(|other| *other != pane);

        if let Some(target) = std::iter::once(pane).chain(others).find(has_item) {
            let view = self.panes[&target].place.view;
            return self.go_to(target, Place { view, item });
        }

        let view = match item {
            Item::Range(_) | Item::Net(_) | Item::Unlinked | Item::FunctionPoint(..) => View::GroupAddresses,
            Item::Space(_) | Item::NoSpace | Item::Function(_) | Item::Task(_) => View::Buildings,
            Item::Trade(_) => View::Trades,
            Item::Manufacturer(_) | Item::CatalogSection(_) | Item::Product(_) => View::Catalog,
            // The search folders are in whichever view they were opened from.
            Item::Project
            | Item::SearchFolders
            | Item::Outdated
            | Item::OutdatedDevice(_)
            | Item::NoLine
            | Item::Area(_)
            | Item::Segment(_)
            | Item::Device(_)
            | Item::Certificate(_)
            | Item::Interface(..)
            | Item::AdditionalAddress(..)
            | Item::Object(..) => View::Topology,
        };
        self.go_to(pane, Place { view, item });
    }

    // ================================================================================
    // Drawing
    // ================================================================================

    pub fn show(&mut self, ui: &mut Ui, interfaces: &mut Interfaces, monitor: &mut Monitor) {
        self.refresh(ui);

        let palette = Palette::from_ui(ui);
        let bar = Frame::new().fill(palette.panel).inner_margin(Margin::symmetric(8, 6));

        Panel::top("toolbar").frame(bar).show(ui, |ui| self.show_toolbar(ui, interfaces));
        self.show_messages(ui);

        // Two panels with an ID each, so the wide one is as wide as before
        // when it comes back.
        let frame = Frame::new().fill(palette.panel);
        if self.shows_properties {
            Panel::right("properties")
                .default_size(290.0)
                .size_range(220.0..=480.0)
                .frame(frame)
                .show(ui, |ui| self.show_side(ui));
        } else {
            Panel::right("properties rail")
                .exact_size(BAR_HEIGHT)
                .resizable(false)
                .frame(frame)
                .show(ui, |ui| self.show_rail(ui));
        }

        CentralPanel::default()
            .frame(Frame::new().fill(palette.surface))
            .show(ui, |ui| self.show_panes(ui, interfaces, monitor));

        // A dialog has the keyboard to itself.
        if self.dialog.is_some() {
            self.show_dialog(ui);
        } else if !monitor.has_dialog()
            && !interfaces.show_dialog(ui, &mut self.session)
            && !self.operations.show_question(ui, &mut self.session)
        {
            self.handle_shortcuts(ui);
        }
        self.calculate_status(ui);
        drag::show_dragged(ui.ctx());

        // The panes show an edit or a product in the next frame.
        if self.session.editor().revision() != self.shown_revision || self.session.is_loading_products() {
            ui.ctx().request_repaint_after(PRODUCT_POLL.min(Duration::from_millis(10)));
        }
    }

    fn handle_shortcuts(&mut self, ui: &Ui) {
        let (back, forward) = ui.input_mut(|input| {
            let back = input.consume_key(Modifiers::ALT, Key::ArrowLeft);
            let forward = input.consume_key(Modifiers::ALT, Key::ArrowRight);

            (
                back || input.pointer.button_pressed(PointerButton::Extra1),
                forward || input.pointer.button_pressed(PointerButton::Extra2),
            )
        });

        if back {
            self.go_back();
        }

        if forward {
            self.go_forward();
        }

        // A text field has an undo of its own. A tree or a table that has the
        // focus does not.
        let is_typing = ui.ctx().text_edit_focused();
        let (save, redo, undo, delete) = ui.input_mut(|input| {
            let save = input.consume_key(Modifiers::COMMAND, Key::S);
            let redo = !is_typing
                && (input.consume_key(Modifiers::COMMAND | Modifiers::SHIFT, Key::Z)
                    || input.consume_key(Modifiers::COMMAND, Key::Y));
            let undo = !is_typing && input.consume_key(Modifiers::COMMAND, Key::Z);

            let delete = !is_typing && input.consume_key(Modifiers::NONE, Key::Delete);

            (save, redo, undo, delete)
        });

        if save && self.has_unsaved_edits() {
            self.save();
        }

        if redo {
            self.redo();
        }

        if undo {
            self.undo();
        }

        if delete && let Some(deletion) = self.panes[&self.focused].deletion(self.session.editor().project()) {
            self.change(self.focused, deletion);
            // The message and the dialog were drawn before this.
            ui.ctx().request_repaint();
        }
    }

    fn show_toolbar(&mut self, ui: &mut Ui, interfaces: &mut Interfaces) {
        ui.with_layout(Arrangement::right_to_left(Align::Center), |ui| {
            let devices = self.selected_devices();
            interfaces.show_selector(ui, &mut self.session, &devices);
            self.show_split_menu(ui);
            ui.separator();
            self.show_edit_buttons(ui);
            ui.separator();
            self.show_change_buttons(ui);
            self.show_program_menu(ui);

            // The way to the item gets what the buttons leave, and is cut
            // off there.
            ui.with_layout(Arrangement::left_to_right(Align::Center), |ui| {
                if icon_button(ui, self.history.can_go_back(), icons::BACK, texts().back).clicked() {
                    self.go_back();
                }

                if icon_button(ui, self.history.can_go_forward(), icons::FORWARD, texts().forward).clicked() {
                    self.go_forward();
                }

                self.show_path(ui);
            });
        });
    }

    /// Whether the project is to be exported. It is asked once for each time
    /// that the button is pressed.
    pub fn take_export_request(&mut self) -> bool {
        std::mem::take(&mut self.wants_export)
    }

    /// Export, save, redo and undo, from the right.
    fn show_edit_buttons(&mut self, ui: &mut Ui) {
        if icon_button(ui, true, icons::EXPORT, texts().export_ets_project).clicked() {
            self.wants_export = true;
        }

        if icon_button(ui, self.has_unsaved_edits(), icons::SAVE, texts().save).clicked() {
            self.save();
        }

        let editor = self.session.editor();
        let redo = editor.redo_label().map(texts().redo_named);
        let undo = editor.undo_label().map(texts().undo_named);

        if icon_button(ui, redo.is_some(), icons::REDO, redo.as_deref().unwrap_or(texts().redo)).clicked() {
            self.redo();
        }

        if icon_button(ui, undo.is_some(), icons::UNDO, undo.as_deref().unwrap_or(texts().undo)).clicked() {
            self.undo();
        }
    }

    /// Delete and add, from the right, for what is selected.
    fn show_change_buttons(&mut self, ui: &mut Ui) {
        let pane = &self.panes[&self.focused];
        let (deletion, additions) = (pane.deletion(self.session.editor().project()), pane.additions(&self.session));

        let (icon, name) = match &deletion {
            Some(Action::Unlink(..)) => (icons::UNLINK, texts().unlink),
            _ => (icons::DELETE, texts().delete),
        };
        if icon_button(ui, deletion.is_some(), icon, name).clicked()
            && let Some(deletion) = deletion
        {
            self.change(self.focused, deletion);
        }

        let chosen = match additions.as_slice() {
            [] | [_] => {
                let name = additions.first().map_or(texts().add, Addition::label);
                let is_clicked = icon_button(ui, !additions.is_empty(), icons::ADD, name).clicked();

                additions.first().filter(|_| is_clicked)
            }
            several => {
                let button = MenuButton::from_button(Button::new(icons::ADD));
                let (response, shown) = button.ui(ui, |ui| {
                    let is_clicked = |addition: &&Addition| ui.button(addition.label()).clicked();
                    let clicked = several.iter().filter(is_clicked).last();
                    if clicked.is_some() {
                        ui.close();
                    }

                    clicked
                });
                name_button(response, texts().add);

                shown.and_then(|shown| shown.inner)
            }
        };
        if let Some(addition) = chosen.cloned() {
            self.change(self.focused, Action::Add(addition));
        }
    }

    /// What to do with the selected devices, or with all of the project.
    /// The devices that are programmed from the toolbar.
    fn selected_devices(&self) -> Vec<ProjectDeviceId> {
        devices_among(self.session.editor().project(), &self.panes[&self.focused].subjects())
    }

    fn show_program_menu(&mut self, ui: &mut Ui) {
        let project = self.session.editor().project();
        let devices = self.selected_devices();

        let label = format!("{}  {}  {}", icons::PROGRAM_DEVICE, texts().program, icons::COLLAPSE);
        let (_, shown) = MenuButton::from_button(Button::new(label))
            .ui(ui, |ui| operations::show_project_menu(ui, project, &devices));

        if let Some(command) = shown.and_then(|shown| shown.inner) {
            self.operate(command);
        }
    }

    fn show_messages(&mut self, ui: &mut Ui) {
        let palette = Palette::from_ui(ui);
        let frame = Frame::new().fill(palette.panel).inner_margin(Margin::symmetric(8, 6));

        if self.is_changed_outside {
            Panel::top("changed outside").frame(frame).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.colored_label(palette.warning, icons::PROBLEM);
                    ui.label(texts().changed_outside);

                    if ui.button(format!("{}  {}", icons::RELOAD, texts().read_again)).clicked() {
                        self.reload();
                    }

                    // A save still refuses to overwrite what is on disk.
                    if ui.button(texts().keep_edits).clicked() {
                        self.is_changed_outside = false;
                    }
                });
            });
        }

        let (icon, colour, text) = match &self.message {
            Some(Message::Problem(text)) => (icons::PROBLEM, palette.error, text),
            Some(Message::Notice(text)) => (icons::INFORMATION, palette.text, text),
            None => return,
        };
        let is_dismissed = message_bar(ui, "message", icon, colour, text);

        if is_dismissed {
            self.message = None;
        }
    }

    fn show_split_menu(&mut self, ui: &mut Ui) {
        let is_split = self.layout.panes().len() > 1;

        let label = format!("{}  {}  {}", icons::SPLIT_BELOW, texts().split_view, icons::COLLAPSE);
        let button = MenuButton::from_button(Button::new(label).selected(is_split));

        button.ui(ui, |ui| {
            let mut entry = |enabled: bool, icon: &str, text: &str| {
                let is_clicked = ui.add_enabled(enabled, Button::new(format!("{icon}  {text}"))).clicked();

                if is_clicked {
                    ui.close();
                }

                is_clicked
            };

            if entry(true, icons::SPLIT_BELOW, texts().split_below) {
                self.split(self.focused, Direction::Below);
            }

            if entry(true, icons::SPLIT_BESIDE, texts().split_beside) {
                self.split(self.focused, Direction::Beside);
            }

            if entry(is_split, icons::CLOSE, texts().close_this_pane) {
                self.close(self.focused);
            }

            if entry(is_split, icons::SINGLE_PANE, texts().keep_only_this_pane) {
                self.close_others();
            }
        });
    }

    fn show_path(&mut self, ui: &mut Ui) {
        let palette = Palette::from_ui(ui);
        let pane = &self.panes[&self.focused];
        let path = pane.path();
        let view = pane.place.view;
        let mut target = None;

        for (index, (icon, label, item)) in path.iter().enumerate() {
            if index > 0 {
                ui.label(RichText::new("/").color(palette.text_weak));
            }

            ui.label(icon.text(&palette, 16.0));

            let is_last = index + 1 == path.len();
            let text = if is_last { strong(label) } else { RichText::new(label) };
            let sense = if is_last { Sense::hover() } else { Sense::click() };
            let response = ui.add(Label::new(text).truncate().sense(sense));

            if !is_last && response.on_hover_cursor(CursorIcon::PointingHand).clicked() {
                target = Some(item.clone());
            }
        }

        if let Some(item) = target {
            self.go_to(self.focused, Place { view, item });
        }
    }

    /// The properties and the operations, of which one is open.
    fn show_side(&mut self, ui: &mut Ui) {
        ui.spacing_mut().item_spacing.y = 0.0;

        match self.side {
            Side::Properties => {
                let frame = Frame::new();
                let foot = Panel::bottom("operations head").exact_size(BAR_HEIGHT).resizable(false).frame(frame);
                foot.show_separator_line(false).show(ui, |ui| self.show_operations_head(ui));
                self.show_properties(ui);
            }
            Side::Operations => {
                self.show_properties_head(ui);
                self.show_operations_head(ui);

                match self.operations.show(ui, &mut self.session) {
                    Some(ListAction::TakeOver(id)) => self.take_over(id),
                    Some(ListAction::Open(device)) => self.prepare(&Item::Device(device)),
                    Some(ListAction::Show(device)) => self.open(self.focused, Item::Device(device)),
                    Some(ListAction::ShowReading(device)) => {
                        self.open(self.focused, Item::Device(device));
                        if let Some(pane) = self.panes.get_mut(&self.focused) {
                            pane.show_reading(&self.session);
                        }
                    }
                    None => {}
                }
            }
        }
    }

    fn show_properties_head(&mut self, ui: &mut Ui) {
        let is_open = self.side == Side::Properties;

        let head = side_head(ui, icons::PROPERTIES, texts().properties, is_open, |ui| {
            if round_button(ui, icons::EXPAND, texts().collapse_properties).clicked() {
                self.finish_typing();
                self.shows_properties = false;
            }
        });
        if head.clicked() {
            self.side = Side::Properties;
        }
    }

    fn show_operations_head(&mut self, ui: &mut Ui) {
        let palette = Palette::from_ui(ui);
        let overview = self.operations.overview(&self.session);

        let head = side_head(ui, icons::OPERATIONS, texts().operations, self.side == Side::Operations, |ui| {
            if overview.unfinished > 0 {
                let place = ui.max_rect().right_center();
                let area = badge(ui, place, overview.unfinished);
                ui.add_space(area.width());
            }
            if overview.is_asking {
                ui.colored_label(palette.warning, icons::ASKS).on_hover_text(texts().waits_for_answer);
            }
            if overview.has_failed {
                ui.colored_label(palette.error, icons::PROBLEM).on_hover_text(texts().operation_failed);
            }
        });
        if head.clicked() && self.finish_typing() {
            self.side = Side::Operations;
        }
    }

    fn show_properties(&mut self, ui: &mut Ui) {
        let palette = Palette::from_ui(ui);
        let subjects = self.panes[&self.focused].subjects();

        self.show_properties_head(ui);
        let count = self.panes[&self.focused].selection().len();
        if count > 1 {
            Frame::new().fill(palette.strip).inner_margin(Margin::symmetric(12, 8)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(strong((texts().selected_count)(count)));
                if subjects.len() > 1 {
                    ui.add(Label::new(RichText::new(texts().changes_all_of_them).color(palette.text_weak)).wrap());
                }
            });
        }

        // Most of what is in these two is up to the product, and a device can be
        // selected without having been opened.
        if matches!(self.section, Section::Security | Section::Network) {
            self.prepare_some(&subjects);
        }
        if self.section == Section::Security
            && let [subject] = subjects.as_slice()
        {
            self.keys.read(&self.session, subject);
        }
        let properties = self.properties_of(&subjects);
        let sections = properties.as_ref().map(Properties::sections).unwrap_or_default();

        // An item without the chosen section shows another one, and the chosen
        // one is back with the next item that has it.
        let section = if sections.contains(&self.section) {
            self.section
        } else {
            sections.first().copied().unwrap_or(Section::Settings)
        };
        self.show_sections(ui, &sections, section);

        let requests = Frame::new()
            .inner_margin(12)
            .show(ui, |ui| self.form.show(ui, &self.session, &subjects, properties, section))
            .inner;

        for (items, request) in requests {
            self.answer(ui, items, request);
        }
    }

    fn properties_of(&mut self, subjects: &[Item]) -> Option<Properties> {
        if let [subject] = subjects {
            return properties::properties(&self.session, subject, &self.keys);
        }

        if self.shared.as_ref().is_none_or(|(items, _)| items != subjects) {
            self.shared = Some((subjects.to_vec(), shared_properties(&self.session, subjects)));
        }

        self.shared.as_ref().map(|(_, properties)| properties.clone())
    }

    /// What is left of the properties while they are hidden: the button that
    /// brings them back, and one for each section that also goes there.
    fn show_rail(&mut self, ui: &mut Ui) {
        let palette = Palette::from_ui(ui);
        ui.spacing_mut().item_spacing.y = 0.0;

        let (top, _) = ui.allocate_exact_size(Vec2::splat(BAR_HEIGHT), Sense::hover());
        ui.painter().hline(top.x_range(), top.bottom() - 0.5, palette.border_stroke());
        let builder = UiBuilder::new().max_rect(top.shrink((BAR_HEIGHT - ROUND_BUTTON) / 2.0));
        draw_on(ui, builder, |ui| {
            if round_button(ui, icons::SHOW_AT_RIGHT, texts().expand_properties).clicked() {
                self.shows_properties = true;
            }
        });

        let subjects = self.panes[&self.focused].subjects();
        let properties = self.properties_of(&subjects);

        for section in properties.map(|properties| properties.sections()).unwrap_or_default() {
            let (icon, name) = section_label(section);
            let (area, response) = ui.allocate_exact_size(Vec2::splat(BAR_HEIGHT), Sense::click());
            response.widget_info(|| WidgetInfo::labeled(accesskit::Role::Button, true, name));

            if response.hovered() {
                ui.painter().rect_filled(area, 0.0, palette.hovered);
            }
            let font = FontId::proportional(17.0);
            ui.painter().text(area.center(), Align2::CENTER_CENTER, icon, font, palette.text);

            if response.on_hover_text(name).clicked() {
                self.section = section;
                self.side = Side::Properties;
                self.shows_properties = true;
            }
        }

        // At the foot, where the line for them is in the open panel.
        let foot = Panel::bottom("operations rail").exact_size(BAR_HEIGHT).resizable(false).frame(Frame::new());
        foot.show(ui, |ui| {
            let palette = Palette::from_ui(ui);
            let overview = self.operations.overview(&self.session);
            let (icon, colour, name) = if overview.is_asking {
                (icons::ASKS, palette.warning, texts().waits_for_answer)
            } else if overview.has_failed {
                (icons::PROBLEM, palette.error, texts().operation_failed)
            } else if overview.unfinished > 0 {
                (icons::OPERATIONS, palette.accent, texts().operations)
            } else {
                (icons::OPERATIONS, palette.text, texts().operations)
            };

            let (area, response) = ui.allocate_exact_size(Vec2::splat(BAR_HEIGHT), Sense::click());
            response.widget_info(|| WidgetInfo::labeled(accesskit::Role::Button, true, texts().operations));
            if response.hovered() {
                ui.painter().rect_filled(area, 0.0, palette.hovered);
            }
            ui.painter().text(area.center(), Align2::CENTER_CENTER, icon, FontId::proportional(17.0), colour);

            if response.on_hover_text(name).clicked() {
                self.show_operations();
            }
        });
    }

    /// The tabs of the properties: an icon with its name below.
    fn show_sections(&mut self, ui: &mut Ui, sections: &[Section], active: Section) {
        const HEIGHT: f32 = 46.0;

        let palette = Palette::from_ui(ui);
        let font = TextStyle::Small.resolve(ui.style());

        // What the names leave of the width is shared, so that a long one has
        // room beside short ones.
        let widths: Vec<f32> = sections
            .iter()
            .map(|section| {
                let name = section_label(*section).1.to_owned();
                ui.painter().layout_no_wrap(name, font.clone(), palette.text).size().x
            })
            .collect();
        let gap = (ui.available_width() - widths.iter().sum::<f32>()) / sections.len().max(1) as f32;

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;

            for (&section, width) in sections.iter().zip(widths) {
                let (icon, name) = section_label(section);
                let is_active = section == active;

                let (area, response) = ui.allocate_exact_size(vec2(width + gap, HEIGHT), Sense::click());
                response.widget_info(|| WidgetInfo::selected(accesskit::Role::Tab, true, is_active, name));

                if response.clicked() {
                    self.section = section;
                }

                let line = area.with_min_y(area.bottom() - 2.0);
                if is_active {
                    ui.painter().rect_filled(area, 0.0, palette.surface);
                    ui.painter().rect_filled(line, 0.0, palette.accent);
                } else if response.hovered() {
                    ui.painter().rect_filled(area, 0.0, palette.hovered);
                }

                let colour = if is_active { palette.accent } else { palette.text };
                let text = |ui: &Ui, y: f32, text: &str, font: FontId| {
                    ui.painter().text(pos2(area.center().x, area.top() + y), Align2::CENTER_CENTER, text, font, colour);
                };
                text(ui, 15.0, icon, FontId::proportional(17.0));
                text(ui, 33.0, name, font.clone());
            }
        });
        let bottom = ui.cursor().top();
        ui.painter().hline(ui.max_rect().x_range(), bottom, palette.border_stroke());
    }

    fn show_panes(&mut self, ui: &mut Ui, interfaces: &mut Interfaces, monitor: &mut Monitor) {
        // What is no longer offered goes, and the pane stays with something else.
        for pane in self.layout.panes() {
            if !self.panes[&pane].place.view.is_offered() {
                self.move_to(pane, Place::start(View::Buildings));
            }
        }
        // The monitor has the connection. Without it the first page says how it
        // is.
        let is_monitored = self.pane_with(View::Monitor).is_some();
        let is_page = |pane: &PaneId| matches!(self.panes[pane].place.view, View::Page(_));
        let with_connection = self.layout.panes().into_iter().find(is_page).filter(|_| !is_monitored);

        let (panes, dividers) = self.layout.arrange(ui.available_rect_before_wrap());
        let mut action = None;

        for &(pane, area) in &panes {
            // A press anywhere in a pane focuses it, whatever it hits.
            if ui.rect_contains_pointer(area) && ui.input(|input| input.pointer.any_pressed()) {
                self.focused = pane;
            }

            let has_others = panes.len() > 1;
            let done = if self.panes[&pane].place.view.is_of_monitor() {
                let has_connection = with_connection == Some(pane);
                self.show_monitor(ui, pane, area, (has_others, has_connection), interfaces, monitor)
            } else {
                if let Some(shown) = self.panes.get_mut(&pane)
                    && let Some(tab) = shown.tabs.get_mut(shown.active_tab)
                {
                    tab.show_values(&self.session, monitor);
                }

                self.show_pane(ui, pane, area, has_others)
            };
            if let Some(done) = done {
                action = Some((pane, done));
            }
        }

        show_dividers(ui, &mut self.layout, &dividers);

        let [device, keyring] = [Page::Device, Page::Keyring].map(|page| self.pane_with(View::Page(page)).is_some());
        monitor.set_shown(device, keyring, ui.ctx());
        if let Some(does) = monitor.take_keyring_use()
            && let Some(problem) = self.pick_keyring(ui, does)
        {
            self.message = Some(problem);
        }

        // A click beside a field ends the typing in it and does something of
        // its own as well, which may leave the place that was typed in.
        for pane in panes.iter().map(|(pane, _)| pane) {
            let Some(pane) = self.panes.get_mut(pane) else { continue };
            let item = pane.item();

            for change in std::mem::take(&mut pane.entered) {
                self.edit_or_explain(&item, change);
            }
        }

        match action {
            // The way back from a row to what the table is about.
            Some((pane, PaneAction::Select(item))) if item == self.panes[&pane].place.item => {
                self.finish_typing();
                self.focused = pane;
                self.panes.get_mut(&pane).into_iter().for_each(Pane::deselect);
            }
            Some((pane, PaneAction::Select(item))) => {
                let view = self.panes[&pane].place.view;
                self.go_to(pane, Place { view, item });
            }
            Some((pane, PaneAction::Open(item))) => self.open(pane, item),
            Some((pane, PaneAction::Switch(view))) => self.go_to(pane, Place::start(view)),
            Some((pane, PaneAction::LoadAgain)) => {
                if let Item::Device(id) = self.panes[&pane].item() {
                    let result = self.session.load_device(&id);
                    self.message = result.err().map(|error| Message::Problem(error_message(&error)));

                    for pane in self.panes.values_mut() {
                        pane.refresh(&self.session);
                    }
                }
            }
            Some((pane, PaneAction::ShowOctets(target))) => {
                if let Some(pane) = self.panes.get_mut(&pane) {
                    pane.show_octets(&self.session, target);
                }
            }
            Some((pane, PaneAction::Change(action))) => self.change(pane, action),
            Some((_, PaneAction::Operate(command))) => self.operate(command),
            Some((_, PaneAction::Access(net))) => {
                let project = self.session.editor().project();
                if let Some(address) = project.nets.get(&net).map(|net| net.address) {
                    // The way to the devices that it is for.
                    let is_linked = |device: &&ProjectDevice| device.all_memberships().any(|link| link.net == net);
                    let devices: Vec<_> =
                        project.devices.values().filter(is_linked).map(|device| device.id.clone()).collect();

                    monitor.access(address, || interfaces.preferred(&self.session, &devices));
                    ui.ctx().request_repaint();
                }
            }
            Some((_, PaneAction::LookInto(device))) => {
                let address = self.session.editor().project().devices.get(&device).and_then(|device| device.address);
                if let Some(address) = address {
                    let preferred = || interfaces.preferred(&self.session, std::slice::from_ref(&device));
                    monitor.look_into(address, preferred, ui.ctx());
                    ui.ctx().request_repaint();
                }
            }
            Some((_, PaneAction::Import)) => self.pick_products(ui),
            Some((_, PaneAction::Edit(edits))) => {
                if self.finish_typing() {
                    self.edit_all(edits, None);
                }
            }
            Some((pane, PaneAction::Split(direction))) => self.split(pane, direction),
            Some((pane, PaneAction::Close)) => self.close(pane),
            None => {}
        }
    }

    fn show_pane(&mut self, ui: &mut Ui, id: PaneId, area: Rect, has_others: bool) -> Option<PaneAction> {
        let choices = self.choices(id);
        let pane = self.panes.get_mut(&id)?;

        let widest = (area.width() * TREE_SHARE).max(MIN_TREE_WIDTH);
        let divide_x = area.left() + self.tree_width.clamp(MIN_TREE_WIDTH, widest);
        let tree_area = area.with_max_x(divide_x);
        let table_area = area.with_min_x(divide_x + SPLITTER);

        let from_tree = within(ui, ("tree", id), tree_area, |ui| {
            let switched = show_selector(ui, pane.place.view, &choices, |view| (view.icon(), view.label()));
            let view = pane.place.view;
            let mut asked = None;

            let selected = pane.tree.show_with(ui, &pane.nodes, &pane.place.item, |response, node| {
                let item = node.key.found();
                let along = || vec![item.clone()];
                let label = |_: &[Item]| (node.icon, node.label.clone());
                let dropped = drag::handle_row(response, &self.session, view, &item, along, label);
                let from_menu = row_menu(response, &self.session, view, &pane.nodes, &node.key, along);

                asked = asked.take().or(dropped.map(PaneAction::from)).or(from_menu);
            });

            asked.or(selected.map(PaneAction::Select)).or(switched.map(PaneAction::Switch))
        });
        let from_table =
            within(ui, ("table", id), table_area, |ui| show_tabs(ui, &self.session, pane, area.size(), has_others));

        let between = area.with_min_x(divide_x).with_max_x(divide_x + SPLITTER);
        let moved = splitter(ui, ("tree", id), between, CursorIcon::ResizeHorizontal).x;
        if moved != 0.0 {
            self.tree_width = (divide_x - area.left() + moved).clamp(MIN_TREE_WIDTH, widest);
        }

        self.mark_focused(ui, id, area, has_others);

        from_tree.or(from_table)
    }

    /// The views that `pane` can switch to. There is one of each page.
    fn choices(&self, pane: PaneId) -> Vec<View> {
        let is_elsewhere =
            |view: View| matches!(view, View::Page(_)) && self.pane_with(view).is_some_and(|other| other != pane);

        View::ALL.into_iter().filter(|view| view.is_offered() && !is_elsewhere(*view)).collect()
    }

    /// A pane that shows something of the monitor, all across it. Only its head
    /// is like that of the others. It `has_connection` if it has to say how the
    /// connection of the monitor is.
    fn show_monitor(
        &mut self,
        ui: &mut Ui,
        id: PaneId,
        area: Rect,
        (has_others, has_connection): (bool, bool),
        interfaces: &mut Interfaces,
        monitor: &mut Monitor,
    ) -> Option<PaneAction> {
        let choices = self.choices(id);
        let pane = self.panes.get_mut(&id)?;
        let view = pane.place.view;

        let widest = (area.width() * TREE_SHARE).max(MIN_TREE_WIDTH);
        let divide_x = area.left() + self.tree_width.clamp(MIN_TREE_WIDTH, widest);
        let head = area.with_max_y(area.top() + BAR_HEIGHT);

        let switched = within(ui, ("tree", id), head.with_max_x(divide_x), |ui| {
            show_selector(ui, view, &choices, |view| (view.icon(), view.label()))
        });
        let from_head = within(ui, ("table", id), head.with_min_x(divide_x), |ui| {
            show_head(ui, area.size(), has_others, |ui| {
                if let View::Page(page) = view {
                    monitor.show_page_tabs(ui, page);
                }
            })
        });
        let found = within(ui, ("monitor", id), area.with_min_y(head.bottom()), |ui| {
            // The panes have no gaps between their rows, but this has a bar
            // that may take several lines.
            ui.spacing_mut().item_spacing.y = 4.0;

            let View::Page(page) = view else { return monitor.show(ui, &mut pane.monitor, interfaces) };
            if has_connection {
                monitor.show_short_connection(ui, interfaces);
            }
            monitor.show_page(ui, page);
            None
        });
        self.mark_focused(ui, id, area, has_others);

        let from_head = from_head.map(|button| match button {
            PaneButton::Split(direction) => PaneAction::Split(direction),
            PaneButton::Close => PaneAction::Close,
        });

        switched.map(PaneAction::Switch).or(from_head).or(found.map(PaneAction::Open))
    }

    /// The focused pane carries a line in the chosen colour.
    fn mark_focused(&self, ui: &Ui, id: PaneId, area: Rect, has_others: bool) {
        if has_others && self.focused == id {
            let line = Rect::from_min_size(area.min, vec2(area.width(), 2.0));
            ui.painter().rect_filled(line, 0.0, Palette::from_ui(ui).accent);
        }
    }
}

/// The head of the properties or of the operations, all of which opens them.
/// `extras` go to the right edge.
fn side_head(ui: &mut Ui, icon: &str, title: &str, is_open: bool, extras: impl FnOnce(&mut Ui)) -> Response {
    let palette = Palette::from_ui(ui);
    let place = Rect::from_min_size(ui.cursor().min, vec2(ui.available_width(), BAR_HEIGHT));

    // Below what the bar has on it, or it would take the clicks of that.
    let response = ui.interact(place, ui.scope_id().with(title), Sense::click());
    response.widget_info(|| WidgetInfo::selected(accesskit::Role::Button, true, is_open, title));
    let fill = if response.hovered() && !is_open { palette.hovered } else { palette.panel };

    bar(ui, fill, |ui| {
        let colour = if is_open { palette.accent } else { palette.text_weak };
        ui.label(RichText::new(icon).size(16.0).color(colour));
        ui.add(Label::new(strong(title)).selectable(false));
        ui.with_layout(Arrangement::right_to_left(Align::Center), extras);
    });
    ui.painter().hline(place.x_range(), place.top(), palette.border_stroke());

    response
}

/// The devices among `items`, in the order of their addresses.
fn devices_among(project: &AuthoredProject, items: &[Item]) -> Vec<ProjectDeviceId> {
    let device = |item: &Item| if let Item::Device(id) = item { project.devices.get(id) } else { None };
    let mut devices: Vec<_> = items.iter().filter_map(device).collect();
    by_address(&mut devices);

    devices.into_iter().map(|device| device.id.clone()).collect()
}

fn section_label(section: Section) -> (&'static str, &'static str) {
    match section {
        Section::Settings => (icons::SETTINGS, texts().settings),
        Section::Security => (icons::SECURITY, texts().security),
        Section::Network => (icons::NETWORK, texts().ip),
        Section::Comment => (icons::COMMENT, texts().comment),
        Section::Information => (icons::INFORMATION, texts().information),
    }
}

/// The menu of a row on the other mouse button, with what there is to do with
/// `item` and the others of `about`, which is asked for once the menu is open.
fn row_menu(
    response: &Response,
    session: &Session,
    view: View,
    nodes: &[Node<Item>],
    item: &Item,
    about: impl FnOnce() -> Vec<Item>,
) -> Option<PaneAction> {
    let mut asked = None;
    response.context_menu(|ui| {
        let items = about();

        // Only where devices are all there is: what is done with a line or a
        // room is not meant for each device in it.
        if items.iter().all(|item| matches!(item, Item::Device(_))) {
            let project = session.editor().project();
            let devices = devices_among(project, &items);
            let label = format!("{}  {}", icons::PROGRAM_DEVICE, texts().program);
            let command = ui.menu_button(label, |ui| operations::show_menu(ui, project, &devices)).inner.flatten();
            asked = command.map(PaneAction::Operate);

            if expert_mode()
                && let [device] = &devices[..]
            {
                let has_address = project.devices.get(device).is_some_and(|device| device.address.is_some());
                let label = format!("{}  {} …", icons::SEARCH, texts().look_into_device);
                if ui.add_enabled(has_address, Button::new(label)).clicked() {
                    asked = Some(PaneAction::LookInto(device.clone()));
                }
            }
            ui.separator();
        }

        if let [Item::Net(net)] = &items[..] {
            if ui.button(format!("{}  {} …", icons::SEND, texts().send_access)).clicked() {
                asked = Some(PaneAction::Access(net.clone()));
            }
            ui.separator();
        }

        let change = structure::show_menu(ui, session, view, &items_to(nodes, item), &items);
        asked = asked.take().or(change.map(PaneAction::Change));
    });

    asked
}

fn object_menu(
    response: &Response,
    session: &Session,
    objects: impl FnOnce() -> Vec<Item>,
    net: Option<&NetId>,
) -> Option<PaneAction> {
    let mut asked = None;
    response.context_menu(|ui| {
        asked = structure::show_object_menu(ui, session.editor().project(), &objects(), net);
    });

    asked.map(PaneAction::Change)
}

/// There is nothing to see in a product, but devices to make of it.
fn open_row(session: &Session, action: RowAction<'_, Entry>) -> Option<PaneAction> {
    match action {
        RowAction::Open(Entry { item: item @ Item::Product(_), .. }) => {
            let devices = structure::devices_of(session, std::slice::from_ref(item))?;
            Some(PaneAction::Change(Action::Add(Addition::Devices(devices))))
        }
        RowAction::Open(entry) => Some(PaneAction::Open(entry.item.clone())),
        RowAction::Select(_) => None,
    }
}

/// The tabs of a pane with the table of the active one, and at the right the
/// buttons that split and close the pane. `size` is that of the whole pane.
fn show_tabs(ui: &mut Ui, session: &Session, pane: &mut Pane, size: Vec2, has_others: bool) -> Option<PaneAction> {
    let palette = Palette::from_ui(ui);
    let mut action = None;
    let mut chosen = pane.active_tab;

    bar(ui, palette.strip, |ui| {
        ui.with_layout(Arrangement::right_to_left(Align::Center), |ui| {
            action = show_pane_buttons(ui, size, has_others).map(|button| match button {
                PaneButton::Split(direction) => PaneAction::Split(direction),
                PaneButton::Close => PaneAction::Close,
            });

            ui.with_layout(Arrangement::left_to_right(Align::Center), |ui| {
                // A narrow pane cuts its tabs off before the buttons.
                ui.set_clip_rect(ui.max_rect().intersect(ui.clip_rect()));

                for (index, tab) in pane.tabs.iter().enumerate() {
                    if tab_button(ui, index == pane.active_tab, tab.icon, tab.title, tab.count()).clicked() {
                        chosen = index;
                    }
                }
            });
        });
    });

    if chosen != pane.active_tab {
        let typed = pane.typed().and_then(ParameterView::take);
        pane.entered.extend(typed);
        pane.active_tab = chosen;
    }

    let title = pane.path().pop().map(|(_, label, _)| label).unwrap_or_default();
    let Some(tab) = pane.tabs.get_mut(pane.active_tab) else { return action };

    // A tab has a filter, a scroll position and column widths of its own.
    let opened = ui
        .push_id((tab.id(), pane.place.view), |ui| {
            let table = match &mut tab.content {
                Content::Table(table) => table,
                Content::Plan(plan) => return plan.show(ui, session).map(PaneAction::ShowOctets),
                Content::Parameters(parameters) => {
                    let mut actions = bar(ui, palette.panel, |ui| parameters.show_bar(ui, session, &title));
                    actions.extend(parameters.show(ui, session));

                    let mut asked = None;
                    for action in actions {
                        match action {
                            ParameterAction::Edit(change) => pane.entered.push(change),
                            ParameterAction::TryAgain => asked = Some(PaneAction::LoadAgain),
                        }
                    }

                    return asked;
                }
            };
            let view = pane.place.view;
            let mut asked = None;
            bar(ui, palette.panel, |ui| {
                ui.with_layout(Arrangement::right_to_left(Align::Center), |ui| {
                    let import = format!("{}  {}", icons::IMPORT, texts().import);
                    if view == View::Catalog && ui.button(import).on_hover_text(texts().import_products).clicked() {
                        asked = Some(PaneAction::Import);
                    }

                    table.show_bar(ui, &title);
                });
            });

            let opened = table
                .show_with(ui, |response, entry, about| {
                    let item = entry.stands_for();
                    let along = || stand_for(about);
                    let label =
                        |items: &[Item]| (contents::label_of(session, &item).0, contents::label_of_all(session, items));
                    let dropped = drag::handle_row(response, session, view, &item, along, label);

                    let from_menu = if entry.object.is_some() {
                        object_menu(response, session, along, linked_here(&pane.place.item))
                    } else {
                        row_menu(response, session, view, &pane.nodes, &item, along)
                    };

                    asked = asked.take().or(dropped.map(PaneAction::from)).or(from_menu);
                })
                .and_then(|action| open_row(session, action));

            asked.or(opened)
        })
        .inner;

    action.or(opened)
}
