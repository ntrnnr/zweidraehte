//! Looks into a device, beside the telegrams that this makes.
//!
//! ```text
//! / Search \/ Overview \/ Properties \/ Memory \
//! | address | security | access key          |
//! | Scan  Read  Write                        |
//! +------------------------------------------+
//! | how the device is doing, or its objects  |
//! | and their properties, or octets, which   |
//! | are changed where they are shown         |
//! +------------------------------------------+
//! | what is about to change, old and new     |
//! +------------------------------------------+
//! ```
//!
//! What is shown is what the device said last. A value that is typed in is
//! shown beside the present one, and goes out with "Write" only. Then only what
//! changed is written.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

use eframe::egui::{
    Align, Align2, Button, ComboBox, Event, EventFilter, Frame, Grid, Id, Key, Label, Layout, Margin, Modifiers, Panel,
    RichText, ScrollArea, Sense, TextEdit, TextStyle, Ui, Widget, WidgetInfo, accesskit,
};
use egui_extras::{Column as TableColumn, TableBuilder};
use zweidraehte_client::IndividualAddress;
use zweidraehte_dissect::{KeyName, interpret_property};
use zweidraehte_download::AddressSpace;
use zweidraehte_download::access::{Credential, PropertyDescription};
use zweidraehte_download::build::{PlacedRow, PlacedTable, RowContent};
use zweidraehte_editor::monitor::{
    InspectedDevice, Inspection, InspectionRequest, InspectionState, Masks, SearchRequest, SequenceBehind,
};
use zweidraehte_inspect::{
    AccessKey, AnalogMeaning, AnalogReading, Findings, MemoryService, Object, Property, Reading, Snapshot,
};
use zweidraehte_project::parse_access_key;
use zweidraehte_proto::dpt::InterfaceObjectType;
use zweidraehte_proto::messages::apdu::restart::EraseCode;
use zweidraehte_proto::pid;

use super::composer::{read_octets, text_field};
use super::names::Names;
use super::protection::Protection;
use super::search::SearchPanel;
use super::synchronization::{Outcome, Synchronization};
use crate::columns::MIN_WIDTH;
use crate::expert::{connected, flag_text, table_label};
use crate::hex::{Hex, IN_A_ROW, Owner};
use crate::icons;
use crate::language::texts;
use crate::theme::{Palette, strong};
use crate::widgets::choose_tab;

const ADDRESS_WIDTH: f32 = 80.0;
/// Room for the hint, and for 8 digits.
const KEY_WIDTH: f32 = 100.0;
/// The levels that a key can be set for. The one below them, 15, is what a
/// device grants without one.
const KEYED_LEVELS: std::ops::Range<u8> = 0..15;
/// A request has six bits for the channel of an A/D converter.
const HIGHEST_CHANNEL: u8 = 0x3F;
/// The most that are read at once. A device gives a few hundred octets a second.
const MOST_OCTETS: usize = 0x1_0000;
/// How many octets of a value are in the list. The field for it has them all.
const OCTETS_IN_LIST: usize = 64;
/// Stands for what the device does not give.
const NO_OCTET: &str = "--";

const NUMBER_WIDTH: f32 = 44.0;
const ROW_HEIGHT: f32 = 24.0;
/// The columns of [`cells_of`], but for the last one, which has the rest.
const COLUMN_WIDTHS: [f32; 9] = [52.0, 56.0, 230.0, 190.0, 28.0, 28.0, 44.0, 44.0, 260.0];
const VALUE_COLUMN: usize = 8;
type Cells = [String; COLUMN_WIDTHS.len() + 1];

/// What a master reset can erase (03/05/02 §3.7.1).
const ERASE_CODES: [EraseCode; 7] = [
    EraseCode::Confirmed,
    EraseCode::ResetParam,
    EraseCode::ResetLinks,
    EraseCode::ResetAP,
    EraseCode::ResetIA,
    EraseCode::FactoryResetKeepIA,
    EraseCode::FactoryReset,
];

/// What the overview shows of the device object, in the order of
/// `Texts::inspect_about`.
const ABOUT_DEVICE: [u16; 8] = [
    pid::SERIAL_NUMBER,
    pid::MANUFACTURER_ID,
    pid::ORDER_INFO,
    pid::device::HARDWARE_TYPE,
    pid::FIRMWARE_REVISION,
    pid::VERSION,
    pid::device::MAX_APDU_LENGTH,
    pid::device::PROGMODE,
];

/// The page and what it knows of each device it was used for.
#[derive(Default)]
pub struct DevicePage {
    address: String,
    /// The device in [`address`](Self::address), and the choice of its security.
    device: Option<IndividualAddress>,
    /// 0 is for none, the others are the keys that there are.
    security: usize,
    /// What the user typed in place of the access key of the project.
    access_key: String,
    tab: Tab,

    search: SearchPanel,
    /// The last request was a search.
    is_searching: bool,
    /// The last request was for sequence numbers.
    is_synchronizing: bool,
    opens_keyring: bool,
    /// The device to look into once the search has ended.
    opens_next: Option<IndividualAddress>,

    known: BTreeMap<IndividualAddress, Snapshot>,
    /// The device that was asked last, and what became of it.
    asked: Option<IndividualAddress>,
    state: InspectionState,
    answer: Option<Vec<u8>>,
    restart_time: Option<Duration>,
    analog: Option<AnalogReading>,
    synchronization: Synchronization,
    /// The synchronisation of several devices, until something else is asked.
    round: Option<Round>,
    /// The master reset that is being filled in.
    reset: Option<Reset>,
    /// The access key that is being filled in.
    new_key: Option<NewKey>,
    /// What the last request was to set, by its level.
    sent_key: Option<(u8, AccessKey)>,
    /// What to read of the A/D converter, while the form for it is open.
    channel: Option<Channel>,

    /// What is still to be asked after that. A write to several places takes a
    /// request for each.
    queue: VecDeque<(InspectedDevice, InspectionRequest)>,

    /// Objects whose properties are shown.
    expanded: BTreeSet<u16>,
    /// What "Read" is for, by object and property. A single one can be changed.
    selection: BTreeSet<Place>,
    /// Where a selection of several rows starts.
    anchor: Option<Place>,
    /// What the user typed for it, if anything.
    value: Option<String>,
    takes_focus: bool,
    /// The one that was added, until its row was scrolled to.
    reveals: Option<Place>,
    /// The numbers of a property that is not in the list.
    object: String,
    property: String,
    /// Whether it is on its way to the device.
    is_written: bool,

    service: Option<MemoryService>,
    start: String,
    end: String,
    /// What was asked for last, which is what is drawn.
    area: Option<Area>,
    /// An octet by its place in the area, and whether its second digit is next.
    cursor: usize,
    is_low: bool,
    /// The octets the user typed, by their address. They are of the service in
    /// [`area`](Self::area).
    edits: BTreeMap<u32, u8>,

    masks: Option<Masks>,
    /// The tables in the memory of the device, as far as they were found.
    tables: Vec<PlacedTable>,
}

/// A request to one device after the other, whether the one before went well or
/// not.
#[derive(Default)]
struct Round {
    is_under_way: bool,
    count: usize,
    done: usize,
}

struct Reset {
    erase_code: EraseCode,
    channel: String,
}

struct Channel {
    number: String,
    count: String,
}

struct NewKey {
    level: String,
    key: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Tab {
    Search,
    Overview,
    #[default]
    Properties,
    Memory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Area {
    service: MemoryService,
    address: u32,
    length: usize,
}

/// What the page wants from the monitor.
pub enum Wanted {
    Ask {
        device: InspectedDevice,
        request: InspectionRequest,
        known: Option<Snapshot>,
    },
    Search {
        request: SearchRequest,
        known: Findings,
    },
    Stop,
    /// To see the sequence numbers of the devices.
    Keyring,
}

impl DevicePage {
    /// Look into the device at `address`.
    pub fn open(&mut self, address: IndividualAddress) {
        // A request that is under way is for the one that is shown.
        if !self.is_asking() {
            self.address = address.to_string();
            self.tab = Tab::Overview;
        }
    }

    /// Where devices have what, by their mask. What was known once stays, since
    /// it does not depend on a project.
    pub fn know(&mut self, masks: Option<Masks>) {
        if masks.is_some() && masks != self.masks {
            self.masks = masks;
            self.find_tables();
        }
    }

    /// Look for the tables in what is known of the device.
    fn find_tables(&mut self) {
        let known = self.device.and_then(|device| self.known.get(&device));
        let profile = known.zip(self.masks.as_ref()).and_then(|(known, masks)| masks.profile(known.mask_version));

        self.tables = known.zip(profile).map(|(known, profile)| known.tables(&profile).tables).unwrap_or_default();
    }

    /// Take what became of the last request.
    pub fn take(&mut self, inspection: Inspection) {
        if self.is_searching {
            self.state = inspection.state;
            if let Some(findings) = inspection.findings {
                self.search.findings = findings;
            }
            return;
        }
        let Some(asked) = self.asked else { return };

        self.synchronization.take(asked, &inspection, self.is_synchronizing);
        self.state = inspection.state;
        let is_in_round = self.round.as_ref().is_some_and(|round| round.is_under_way);
        // These are shown for the device that is entered, which a round goes past.
        if !is_in_round {
            self.answer = inspection.answer;
            self.restart_time = inspection.restart_time;
            self.analog = inspection.analog;
        }
        if let Some(snapshot) = inspection.snapshot {
            self.known.insert(asked, snapshot);
        }

        // From now on it takes the new key to get as far as with the old one. It
        // does no harm if the level is not that of the connection.
        if self.state == InspectionState::Done
            && self.device == Some(asked)
            && let Some((level, key)) = self.sent_key.take()
            && key != AccessKey::UNSET
        {
            let granted = self.known.get(&asked).and_then(|known| known.access_level.value());
            if granted.is_none_or(|granted| *granted == level) {
                self.access_key = format!("{:08X}", key.get());
            }
        }

        // What the device has by now is no change any more.
        if self.device == Some(asked)
            && let Some(known) = self.known.get(&asked)
        {
            if let Some(area) = self.area {
                self.edits.retain(|at, new| known.memory.octet(area.service, *at).value() != Some(new));
            }
            if let Some((object, id)) = self.selected()
                && let Some(property) = known.property(object, id)
                && !property.is_function()
                && (self.is_written && self.state == InspectionState::Done
                    || self.value.as_deref().is_some_and(|text| Change::new(property, text) == Ok(None)))
            {
                self.value = None;
            }
        }
        self.find_tables();

        if !is_in_round && !matches!(self.state, InspectionState::UnderWay | InspectionState::Done) {
            self.queue.clear();
        }
    }

    /// The request to go on with, once the one before went well.
    pub fn go_on(&mut self) -> Option<Wanted> {
        if let Some(round) = self.round.as_mut().filter(|round| round.is_under_way) {
            match &self.state {
                InspectionState::Done => round.done += 1,
                // The keyring says why.
                InspectionState::Failed(_) => {}
                InspectionState::Stopped => self.queue.clear(),
                _ => return None,
            }
            round.is_under_way = !self.queue.is_empty();
        } else if self.state != InspectionState::Done {
            return None;
        }
        let (device, request) = self.queue.pop_front()?;

        Some(self.ask(device, request))
    }

    /// Take over which devices have a key.
    pub fn know_secured(&mut self, secured: BTreeSet<IndividualAddress>) {
        self.synchronization.know(secured);
    }

    /// Bring the stored numbers of `devices` up to date, one by one. `accepted`
    /// is the lower number of the only one.
    pub fn synchronize(&mut self, devices: Vec<InspectedDevice>, accepted: Option<SequenceBehind>) -> Option<Wanted> {
        let count = devices.len();
        self.queue = devices.into_iter().map(|device| (device, InspectionRequest::Synchronize { accepted })).collect();
        let (device, request) = self.queue.pop_front()?;

        let wanted = self.ask(device, request);
        self.round = Some(Round { is_under_way: true, count, ..Round::default() });

        Some(wanted)
    }

    /// End the request that is under way, and forget those that wait for it.
    pub fn stop(&mut self) -> Wanted {
        self.queue.clear();

        Wanted::Stop
    }

    /// Whether a device can be asked, as far as this page is concerned.
    pub fn is_free(&self) -> bool {
        !self.is_asking() && self.queue.is_empty()
    }

    /// What came of the synchronisation of `device`.
    pub fn outcome(&self, device: IndividualAddress) -> Option<&Outcome> {
        self.synchronization.outcome(device)
    }

    /// The device whose numbers are on their way.
    pub fn synchronizing(&self) -> Option<IndividualAddress> {
        self.asked.filter(|_| self.is_synchronizing && self.is_asking())
    }

    /// How far the synchronisation of several devices is.
    pub fn progress(&self) -> Option<String> {
        let round = self.round.as_ref()?;
        let progress = (texts().inspect_round)(round.done, round.count);

        Some(if round.is_under_way { format!("{progress} …") } else { progress })
    }

    /// The last request got nowhere, for `reason`.
    pub fn refuse(&mut self, reason: String) {
        self.state = InspectionState::Failed(reason);
        self.queue.clear();
        // The connection is gone, for all of them.
        self.round = None;
    }

    fn ask(&mut self, device: InspectedDevice, request: InspectionRequest) -> Wanted {
        self.asked = Some(device.address);
        self.is_searching = false;
        self.is_synchronizing = matches!(request, InspectionRequest::Synchronize { .. });
        self.state = InspectionState::UnderWay;
        self.is_written = matches!(request, InspectionRequest::WriteProperty { .. });
        self.sent_key = match request {
            InspectionRequest::SetAccessKey { level, key } => Some((level, key)),
            _ => None,
        };
        // One can go on typing in the octets once the answer is there.
        self.takes_focus |=
            matches!(request, InspectionRequest::ReadMemory { .. } | InspectionRequest::WriteMemory { .. });
        self.forget_result();

        Wanted::Ask { known: self.known.get(&device.address).cloned(), device, request }
    }

    fn is_asking(&self) -> bool {
        is_under_way(&self.state)
    }

    /// Draw the tabs of the page, which are in the head of its pane.
    pub fn show_tabs(&mut self, ui: &mut Ui) {
        let tabs = [
            (Tab::Search, icons::DEVICE_SEARCH, texts().search),
            (Tab::Overview, icons::OVERVIEW, texts().inspect_overview),
            (Tab::Properties, icons::PROPERTY_LIST, texts().properties),
            (Tab::Memory, icons::MEMORY, texts().memory),
        ];
        choose_tab(ui, &mut self.tab, &tabs);
    }

    /// Draw the page below its tabs. Nothing can be asked unless `is_connected`.
    pub fn show(&mut self, ui: &mut Ui, protection: Protection<'_>, is_connected: bool) -> Option<Wanted> {
        if !self.is_asking()
            && let Some(address) = self.opens_next.take()
        {
            self.open(address);
        }

        let palette = Palette::from_ui(ui);
        let entered = Frame::new().fill(palette.panel).inner_margin(Margin { left: 8, right: 8, top: 5, bottom: 0 });
        let credentials = entered.show(ui, |ui| {
            ui.set_width(ui.available_width());

            self.show_device(ui, protection)
        });
        let credentials = credentials.inner;
        let access_key = self.access_key(protection);
        let is_free = is_connected && !self.is_asking() && self.queue.is_empty();
        let can_ask = is_free && self.device.is_some() && access_key.is_some();
        // Both rows are one bar.
        ui.add_space(-ui.spacing().item_spacing.y);

        // It takes more than one line where there is no room for all of it.
        let toolbar = Frame::new().fill(palette.panel).inner_margin(Margin::symmetric(8, 5));
        let tools = toolbar.show(ui, |ui| {
            ui.set_width(ui.available_width());

            ui.horizontal_wrapped(|ui| {
                let mut searches = None;
                let requests: Vec<_> = match self.tab {
                    Tab::Search => {
                        self.search.suggest(self.device);
                        searches = self.search.show_bar(ui, is_free);

                        Vec::new()
                    }
                    Tab::Overview => self.show_overview_bar(ui, can_ask).into_iter().collect(),
                    Tab::Properties => self.show_property_bar(ui, can_ask).into_iter().collect(),
                    Tab::Memory => self.show_memory_bar(ui, can_ask),
                };
                ui.separator();

                (requests, searches, self.show_state(ui, is_connected))
            })
        });
        let (mut requests, searches, mut stops) = tools.inner.inner;
        // Tables go up to the edges, and text does not.
        let is_known = self.device.is_some_and(|device| self.known.contains_key(&device));
        let has_table = self.tab == Tab::Properties && is_known;
        let margin = if has_table { Margin::ZERO } else { Margin::symmetric(8, 0) };
        Frame::new().inner_margin(margin).show(ui, |ui| {
            match self.tab {
                Tab::Search => {
                    let can_open = self.is_searching || !self.is_asking();
                    if let Some(address) = self.search.show(ui, protection.names, can_open) {
                        // A search has found what was looked for, then.
                        self.opens_next = Some(address);
                        stops |= self.is_asking();
                    }
                }
                Tab::Overview => requests.extend(self.show_overview(ui, can_ask, protection.names)),
                Tab::Properties => self.show_properties(ui),
                Tab::Memory => self.show_memory(ui, protection.names),
            }
        });

        if std::mem::take(&mut self.opens_keyring) {
            return Some(Wanted::Keyring);
        }
        if stops {
            return Some(self.stop());
        }
        if let Some(request) = searches {
            // What the last request to a device said is not what is shown.
            self.asked = self.device;
            self.is_searching = true;
            self.is_synchronizing = false;
            self.state = InspectionState::UnderWay;
            self.round = None;
            self.forget_result();

            return Some(Wanted::Search { request, known: self.search.findings.clone() });
        }

        let address = self.device?;
        if !requests.is_empty() {
            self.round = None;
        }
        let mut requests = VecDeque::from(requests);
        let first = requests.pop_front()?;
        let credential = self.security.checked_sub(1).and_then(|key| credentials.into_iter().nth(key));
        let credential = credential.map(|(_, credential)| credential).unwrap_or_default();
        let device = InspectedDevice { address, credential, access_key: access_key.flatten() };
        self.queue = requests.into_iter().map(|request| (device.clone(), request)).collect();

        Some(self.ask(device, first))
    }

    /// Draw which device it is, and return the keys that there are for it.
    fn show_device(&mut self, ui: &mut Ui, protection: Protection<'_>) -> Vec<(KeyName, Credential)> {
        let mut credentials = Vec::new();

        ui.horizontal_wrapped(|ui| {
            // The device does not change under a request.
            ui.add_enabled_ui(!self.is_asking(), |ui| {
                text_field(ui, texts().inspect_device, "device", &mut self.address, "1.1.5", ADDRESS_WIDTH);
            });

            let device = self.address.trim().parse().ok();
            credentials = device.map(|device| protection.keys.credentials(device)).unwrap_or_default();
            if std::mem::replace(&mut self.device, device) != device {
                // A device with a key most likely takes nothing without it.
                self.security = usize::from(!credentials.is_empty());
                self.selection.clear();
                self.anchor = None;
                self.area = None;
                self.value = None;
                self.edits.clear();
                self.expanded.clear();
                self.reset = None;
                self.access_key.clear();
                self.new_key = None;
                self.find_tables();
                if self.asked != device {
                    self.state = InspectionState::Idle;
                    self.forget_result();
                }
            }
            self.security = self.security.min(credentials.len());

            if let Some(name) = device.and_then(|device| protection.names.device_name(device)) {
                ui.label(name);
            }
            if let Some(known) = device.and_then(|device| self.known.get(&device)) {
                ui.weak((texts().inspect_mask)(known.mask_version));
            }

            if !credentials.is_empty() {
                let label = ui.label(texts().security).id;
                let name = |choice: usize| match choice.checked_sub(1) {
                    Some(key) => (texts().send_key)(&credentials[key].0),
                    None => texts().send_plain.to_owned(),
                };
                let combo = ComboBox::from_id_salt("device security").selected_text(name(self.security));
                let combo = combo.show_ui(ui, |ui| {
                    for choice in 0..=credentials.len() {
                        ui.selectable_value(&mut self.security, choice, name(choice));
                    }
                });
                combo.response.labelled_by(label);
            }
            self.show_access_key(ui, protection);
        });

        if self.security > 0 && !protection.has_numbers() {
            let warning = RichText::new(texts().send_no_numbers).color(Palette::from_ui(ui).warning);
            ui.add(Label::new(warning).wrap());
        }

        credentials
    }

    /// What to ask the device for access with, if there is anything. `None` if
    /// what was typed is no key.
    fn access_key(&self, protection: Protection<'_>) -> Option<Option<AccessKey>> {
        match self.access_key.trim() {
            "" => Some(self.device.and_then(|device| protection.keys.access_key(device)).map(|known| known.key)),
            typed => parse_access_key(typed).ok().map(|key| Some(AccessKey::new(key))),
        }
    }

    /// The field for it. A device that was never locked needs none.
    fn show_access_key(&mut self, ui: &mut Ui, protection: Protection<'_>) {
        let known = self.device.and_then(|device| protection.keys.access_key(device));
        let hint = match known {
            Some(known) if known.device.is_some() => texts().key_of_device,
            Some(_) => texts().key_of_project,
            None => texts().key_missing,
        };
        let colour = self.access_key(protection).is_none().then(|| Palette::from_ui(ui).error);

        let label = ui.label(texts().access_key).id;
        let field = TextEdit::singleline(&mut self.access_key)
            .id_salt("access key")
            .password(true)
            .hint_text(hint)
            .text_color_opt(colour)
            .desired_width(KEY_WIDTH);
        let field = ui.add_enabled(!is_under_way(&self.state), field).labelled_by(label);
        field.on_hover_text(texts().inspect_access_key_help);
    }

    fn forget_result(&mut self) {
        self.answer = None;
        self.restart_time = None;
        self.analog = None;
    }

    /// Say how it goes. Returns whether to end it.
    fn show_state(&mut self, ui: &mut Ui, is_connected: bool) -> bool {
        let palette = Palette::from_ui(ui);

        // The keyring says how it went for each of them.
        if let Some(progress) = self.progress().filter(|_| is_connected || self.is_asking()) {
            ui.weak(progress);

            return self.is_asking() && ui.button(format!("{} {}", icons::STOP, texts().inspect_stop)).clicked();
        }

        let (text, colour) = match &self.state {
            _ if !is_connected && !self.is_asking() => (texts().inspect_not_connected.to_owned(), palette.warning),
            InspectionState::UnderWay if self.is_searching => (texts().searching.to_owned(), palette.text_weak),
            InspectionState::UnderWay => (texts().inspect_under_way.to_owned(), palette.text_weak),
            InspectionState::Done => (texts().inspect_done.to_owned(), palette.text_weak),
            InspectionState::Stopped => (texts().inspect_stopped.to_owned(), palette.text_weak),
            InspectionState::Failed(reason) => ((texts().inspect_failed)(reason), palette.error),
            _ => return false,
        };

        ui.add(Label::new(RichText::new(text).color(colour)).wrap());

        // Whatever was asked, this is where it can be put right.
        let is_behind =
            self.asked.is_some_and(|asked| self.asked == self.device && self.synchronization.is_behind(asked));
        if is_behind {
            self.opens_keyring = ui.button(texts().security_open).clicked();
        }

        self.is_asking() && ui.button(format!("{} {}", icons::STOP, texts().inspect_stop)).clicked()
    }

    // ================================================================================
    // Overview
    // ================================================================================

    /// What the device object has in `property_id`.
    fn about_device(&self, property_id: u16) -> Option<&[u8]> {
        let known = self.device.and_then(|device| self.known.get(&device))?;

        Some(&known.property(0, property_id)?.value.value()?.octets)
    }

    fn show_overview_bar(&mut self, ui: &mut Ui, can_ask: bool) -> Option<InspectionRequest> {
        let mut request = None;

        if ui.add_enabled(can_ask, Button::new(format!("{} {}", icons::READ, texts().send_read))).clicked() {
            request = Some(InspectionRequest::Overview);
        }

        // Until it is known, on is the more useful one.
        let is_on =
            self.about_device(pid::device::PROGMODE).is_some_and(|mode| mode.last().is_some_and(|it| it & 1 != 0));
        let name = if is_on { texts().inspect_programming_mode_off } else { texts().inspect_programming_mode_on };
        if ui.add_enabled(can_ask, Button::new(format!("{} {name}", icons::PROGRAMMING_MODE))).clicked() {
            request = Some(InspectionRequest::SetProgrammingMode(!is_on));
        }

        if ui.add_enabled(can_ask, Button::new(format!("{} {}", icons::RESTART, texts().restart_device))).clicked() {
            request = Some(InspectionRequest::Restart);
        }
        let reset = Button::new(format!("{} {} …", icons::RESET, texts().inspect_reset)).selected(self.reset.is_some());
        if ui.add_enabled(self.device.is_some(), reset).clicked() {
            self.reset = match self.reset {
                Some(_) => None,
                // The one that erases nothing.
                None => Some(Reset { erase_code: EraseCode::Confirmed, channel: "0".to_owned() }),
            };
        }

        let keys = Button::new(format!("{} {} …", icons::KEY, texts().access_keys)).selected(self.new_key.is_some());
        if ui.add_enabled(self.device.is_some(), keys).clicked() {
            self.new_key = match self.new_key {
                Some(_) => None,
                None => Some(NewKey { level: "0".to_owned(), key: String::new() }),
            };
        }

        let converter = Button::new(format!("{} {} …", icons::MEASURE, texts().inspect_converter));
        if ui.add_enabled(self.device.is_some(), converter.selected(self.channel.is_some())).clicked() {
            self.channel = match self.channel {
                Some(_) => None,
                // The bus voltage, evened out.
                None => Some(Channel { number: "1".to_owned(), count: "8".to_owned() }),
            };
        }

        request
    }

    fn show_overview(&mut self, ui: &mut Ui, can_ask: bool, names: &Names) -> Option<InspectionRequest> {
        let reset = self.show_reset(ui, can_ask, names);
        let key = self.show_new_key(ui, can_ask, names);
        let request = self.show_channel(ui, can_ask).or(key).or(reset);

        if let Some(time) = self.restart_time {
            ui.label((texts().inspect_restarts)(time.as_secs()));
        }
        let Some(known) = self.device.and_then(|device| self.known.get(&device)) else {
            ui.weak(texts().inspect_no_overview_yet);
            return request;
        };

        ScrollArea::vertical().id_salt("overview of a device").auto_shrink(false).show(ui, |ui| {
            Grid::new("overview of a device").num_columns(2).spacing([24.0, 4.0]).show(ui, |ui| {
                for (name, value) in overview(known) {
                    ui.label(name);
                    ui.add(Label::new(value).truncate());
                    ui.end_row();
                }
            });
        });

        request
    }

    /// The form for a master reset. The button in it is the confirmation, so it
    /// says next to it what is lost.
    fn show_reset(&mut self, ui: &mut Ui, can_ask: bool, names: &Names) -> Option<InspectionRequest> {
        let device = self.device?;
        let Reset { erase_code, channel } = self.reset.as_mut()?;
        let palette = Palette::from_ui(ui);

        let is_confirmed = ui.horizontal_wrapped(|ui| {
            let label = ui.label(texts().inspect_erase).id;
            let combo = ComboBox::from_id_salt("erase code").selected_text((texts().inspect_erases)(*erase_code));
            let combo = combo.width(260.0).show_ui(ui, |ui| {
                for choice in ERASE_CODES {
                    ui.selectable_value(erase_code, choice, (texts().inspect_erases)(choice));
                }
            });
            combo.response.labelled_by(label);
            text_field(ui, texts().inspect_channel, "reset channel", channel, "0", NUMBER_WIDTH);

            let channel = channel.trim().parse::<u8>().ok();
            let is_sent = ui
                .add_enabled(
                    can_ask && channel.is_some(),
                    Button::new(format!("{} {}", icons::RESET, texts().inspect_reset)),
                )
                .clicked();

            channel.filter(|_| is_sent)
        });
        if *erase_code != EraseCode::Confirmed {
            let warning = (texts().inspect_reset_warning)(&names.individual(device), erase_code.is_factory_reset());
            ui.add(Label::new(RichText::new(warning).color(palette.warning)).wrap());
        }
        ui.separator();

        let (erase_code, channel) = (*erase_code, is_confirmed.inner?);
        self.reset = None;

        Some(InspectionRequest::MasterReset { erase_code, channel })
    }

    /// The form for an access key. As with a reset, the button is the
    /// confirmation.
    fn show_new_key(&mut self, ui: &mut Ui, can_ask: bool, names: &Names) -> Option<InspectionRequest> {
        let device = self.device?;
        let NewKey { level, key } = self.new_key.as_mut()?;
        let palette = Palette::from_ui(ui);

        let request = ui.horizontal_wrapped(|ui| {
            text_field(ui, texts().inspect_key_level, "key level", level, "0", NUMBER_WIDTH);
            let level = level.trim().parse().ok().filter(|level| KEYED_LEVELS.contains(level));

            // It is shown, as a typing error locks everybody out.
            text_field(ui, texts().inspect_new_key, "new access key", key, texts().access_key_rule, 2.0 * KEY_WIDTH);
            let key = parse_access_key(key).ok().map(AccessKey::new);

            let set = Button::new(format!("{} {}", icons::KEY, texts().inspect_set_key));
            let is_set = ui.add_enabled(can_ask && level.is_some() && key.is_some(), set).clicked();
            let remove = Button::new(format!("{} {}", icons::DELETE, texts().inspect_remove_key));
            let remove = ui.add_enabled(can_ask && level.is_some(), remove);
            let is_removed = remove.on_hover_text(texts().inspect_remove_key_help).clicked();

            let key = if is_removed { Some(AccessKey::UNSET) } else { key.filter(|_| is_set) };

            Some(InspectionRequest::SetAccessKey { level: level?, key: key? })
        });
        let warning = (texts().inspect_new_key_warning)(&names.individual(device));
        ui.add(Label::new(RichText::new(warning).color(palette.warning)).wrap());
        ui.separator();

        let request = request.inner?;
        self.new_key = None;

        Some(request)
    }

    /// The form for the A/D converter, with what was measured last. It stays, as
    /// one reading is seldom enough.
    fn show_channel(&mut self, ui: &mut Ui, can_ask: bool) -> Option<InspectionRequest> {
        let mask_version = self.device.and_then(|device| self.known.get(&device)).map(|known| known.mask_version);
        let Channel { number, count } = self.channel.as_mut()?;

        let request = ui.horizontal_wrapped(|ui| {
            text_field(ui, texts().inspect_analog_channel, "analog channel", number, "1", NUMBER_WIDTH);
            text_field(ui, texts().inspect_analog_count, "analog count", count, "8", NUMBER_WIDTH);
            let channel = number.trim().parse().ok().filter(|channel| *channel <= HIGHEST_CHANNEL);
            let count = count.trim().parse().ok().filter(|count| *count > 0);

            let read = Button::new(format!("{} {}", icons::MEASURE, texts().inspect_analog_read));
            let is_read = ui.add_enabled(can_ask && channel.is_some() && count.is_some(), read).clicked();
            if let Some((reading, mask_version)) = self.analog.zip(mask_version) {
                ui.label(analog_text(&reading, mask_version));
            }

            let (channel, count) = channel.zip(count).filter(|_| is_read)?;

            Some(InspectionRequest::ReadAnalog { channel, count })
        });
        ui.separator();

        request.inner
    }

    // ================================================================================
    // Properties
    // ================================================================================

    fn show_property_bar(&mut self, ui: &mut Ui, can_ask: bool) -> Option<InspectionRequest> {
        let device = self.device?;
        let mut request = None;

        let known = self.known.get(&device);
        let is_scanned = known.is_some_and(Snapshot::is_scanned);
        let name = match known {
            // The overview finds the objects, but nothing of what they list.
            Some(known) if !is_scanned && known.objects.iter().any(|object| !object.properties.is_empty()) => {
                texts().inspect_scan_on
            }
            _ => texts().inspect_scan,
        };
        if ui.add_enabled(can_ask, Button::new(format!("{} {name}", icons::SEARCH))).clicked() {
            // A complete list has nothing left to scan, so begin with a new one.
            if let Some(known) = self.known.get_mut(&device).filter(|_| is_scanned) {
                known.forget_objects();
            }
            request = Some(InspectionRequest::Scan);
        }

        // The buttons stay where they are without a property to use them on.
        let (object, id) = self.selected().unwrap_or_default();
        let property = self.selected().and(self.known.get(&device)).and_then(|known| known.property(object, id));

        // It is not known of one that the device does not describe.
        let may_be_called = property.is_some_and(|property| property.is_function() || !property.is_described);
        if may_be_called {
            let text = self.value.as_deref().unwrap_or_default();
            // It can be called with nothing.
            let data = if text.trim().is_empty() { Some(Vec::new()) } else { read_octets(text).ok() };

            for (name, is_read) in [(texts().inspect_read_state, true), (texts().inspect_call, false)] {
                if ui.add_enabled(can_ask && data.is_some(), Button::new(format!("{} {name}", icons::CALL))).clicked()
                    && let Some(data) = data.clone()
                {
                    request = Some(InspectionRequest::CallFunction { object, property: id, data, is_read });
                }
            }
        }

        // A key would be shown nowhere, and is changed by programming.
        let property = property.filter(|property| !property.is_function() && property.value != Reading::Withheld);
        let to_read = self.to_read();
        let name = if self.selection.is_empty() { texts().inspect_read_all } else { texts().send_read };
        let read = ui.add_enabled(can_ask && !to_read.is_empty(), Button::new(format!("{} {name}", icons::READ)));
        if read.on_hover_text(texts().inspect_read_help).clicked() {
            request = Some(InspectionRequest::ReadProperties(to_read));
        }

        let change =
            property.zip(self.value.as_deref()).and_then(|(property, text)| Change::new(property, text).ok()?);
        if ui
            .add_enabled(can_ask && change.is_some(), Button::new(format!("{} {}", icons::WRITE, texts().send_write)))
            .clicked()
            && let Some(Change { start, count, new, .. }) = change
        {
            request = Some(InspectionRequest::WriteProperty { object, property: id, start, count, data: new });
        }
        ui.separator();

        request.or(self.show_number(ui, can_ask))
    }

    /// Ask for a property that is not in the list, or before there is one.
    fn show_number(&mut self, ui: &mut Ui, can_ask: bool) -> Option<InspectionRequest> {
        text_field(ui, texts().inspect_object, "object index", &mut self.object, "0", NUMBER_WIDTH);
        text_field(ui, texts().inspect_property, "property number", &mut self.property, "242", NUMBER_WIDTH);
        // The services count objects in one octet, and property IDs in 12 bits
        // at the most.
        let object = self.object.trim().parse::<u8>().ok().map(u16::from);
        let property = self.property.trim().parse::<u16>().ok().filter(|property| (1..0x1000).contains(property));
        let place = object.zip(property);

        let add = Button::new(format!("{} {}", icons::ADD, texts().inspect_add));
        let add = ui.add_enabled(can_ask && place.is_some(), add).on_hover_text(texts().inspect_add_help);
        let (object, property) = place.filter(|_| add.clicked())?;
        self.select((object, property));
        self.reveals = Some((object, property));
        self.expanded.insert(object);

        Some(InspectionRequest::FindProperty { object, property })
    }

    /// The selected property, if it is a single one.
    fn selected(&self) -> Option<Place> {
        self.selection.first().copied().filter(|_| self.selection.len() == 1)
    }

    fn select(&mut self, place: Place) {
        self.select_all([place], false);
        self.anchor = Some(place);
        self.takes_focus = true;
    }

    /// Select `places`, instead of what is selected or besides it.
    fn select_all(&mut self, places: impl IntoIterator<Item = Place>, adds: bool) {
        if !adds {
            self.selection.clear();
        }
        self.selection.extend(places);
        self.value = None;
        self.answer = None;
    }

    /// What "Read" asks for: what is selected, or all there is if nothing is.
    /// One that the device does not describe can be a function, and is only read
    /// if the user selects it.
    fn to_read(&self) -> Vec<Place> {
        let Some(known) = self.device.and_then(|device| self.known.get(&device)) else { return Vec::new() };
        let is_readable = |property: &Property| !property.is_function() && property.value != Reading::Withheld;

        if !self.selection.is_empty() {
            let selected = self.selection.iter().copied();

            return selected.filter(|(object, id)| known.property(*object, *id).is_some_and(is_readable)).collect();
        }

        let listed = known.objects.iter().flat_map(|object| object.properties.iter().map(|it| (object.index, it)));
        let all = listed.chain(known.unlisted().filter(|(_, property)| property.is_described));

        all.filter(|(_, property)| is_readable(property)).map(|(object, property)| (object, property.id())).collect()
    }

    /// All objects and properties. The value of the selected one is a field.
    fn show_properties(&mut self, ui: &mut Ui) {
        let Some(known) = self.device.and_then(|device| self.known.get(&device)) else {
            ui.weak(texts().inspect_nothing_yet);
            return;
        };

        if let Some((object, id)) = self.selected()
            && let Some(property) = known.property(object, id)
        {
            let notes = Panel::bottom("property").resizable(false);
            notes.show(ui, |ui| show_notes(ui, property, self.value.as_deref(), self.answer.as_deref()));
        }

        let mut rows = Vec::new();
        for object in &known.objects {
            rows.push(ListRow::Object(object));
            if !self.expanded.contains(&object.index) {
                continue;
            }

            let properties = object.properties.iter().enumerate();
            rows.extend(properties.map(|(index, property)| ListRow::Property {
                object: object.index,
                object_type: object.object_type.value().copied(),
                index: Some(index),
                is_apart: false,
                property,
            }));
            rows.extend(found_early(known, object).into_iter().map(|property| ListRow::Property {
                object: object.index,
                object_type: object.object_type.value().copied(),
                index: None,
                is_apart: false,
                property,
            }));
        }
        if apart(known).next().is_some() {
            rows.push(ListRow::ByNumber);
        }
        rows.extend(apart(known).map(|(object, property)| ListRow::Property {
            object,
            object_type: known.object(object).and_then(|object| object.object_type.value()).copied(),
            index: None,
            is_apart: true,
            property,
        }));

        let titles = texts().inspect_columns;
        let mut table = TableBuilder::new(ui)
            .id_salt("properties of a device")
            .striped(true)
            .resizable(true)
            .sense(Sense::click())
            .cell_margin(Margin::symmetric(4, 0))
            .auto_shrink(false)
            .min_scrolled_height(0.0)
            .max_scroll_height(f32::INFINITY)
            .cell_layout(Layout::left_to_right(Align::Center));
        for width in COLUMN_WIDTHS {
            table = table.column(TableColumn::initial(width).at_least(MIN_WIDTH).clip(true));
        }
        let mut table = table.column(TableColumn::remainder().at_least(120.0).clip(true));
        if let Some(row) = self.reveals.and_then(|added| rows.iter().position(|row| row.place() == Some(added))) {
            table = table.scroll_to_row(row, Some(Align::Center));
            self.reveals = None;
        }

        let mut value_title = None;
        let mut clicked = None;
        let mut folded = None;
        let table = table.header(ROW_HEIGHT, |mut header| {
            for (column, title) in titles.into_iter().enumerate() {
                let (_, response) = header.col(|ui| {
                    let label = ui.add(Label::new(strong(title)).truncate());
                    if column == VALUE_COLUMN {
                        value_title = Some(label.id);
                    }
                });
                response.widget_info(|| WidgetInfo::labeled(accesskit::Role::ColumnHeader, true, title));
            }
        });
        table.body(|body| {
            body.rows(ROW_HEIGHT, rows.len(), |mut drawn| {
                let drawn_index = drawn.index();
                let row = &rows[drawn_index];
                let place = row.place();
                let is_selected = place.is_some_and(|place| self.selection.contains(&place));
                let is_alone = is_selected && self.selection.len() == 1;
                drawn.set_selected(is_selected);

                let cells = row.cells();
                for (column, cell) in cells.iter().enumerate() {
                    drawn.col(|ui| match row {
                        ListRow::Object(object) if column == 0 => {
                            let is_open = self.expanded.contains(&object.index);
                            let icon = if is_open { icons::COLLAPSE } else { icons::EXPAND };
                            let fold = Button::new(strong(format!("{icon} {cell}"))).frame(false);
                            if ui.add(fold).clicked() {
                                folded = Some(object.index);
                            }
                        }
                        ListRow::Object(_) | ListRow::ByNumber => {
                            ui.add(Label::new(strong(cell)).truncate());
                        }
                        ListRow::Property { property, .. }
                            if column == VALUE_COLUMN && is_alone && property.value != Reading::Withheld =>
                        {
                            let mut text = self.value.clone().unwrap_or_else(|| editable(property));
                            ui.spacing_mut().interact_size.y = ROW_HEIGHT - 2.0;
                            let field = TextEdit::singleline(&mut text)
                                .id_salt("property value")
                                .hint_text(cell)
                                .font(TextStyle::Monospace)
                                .margin(Margin::symmetric(4, 1))
                                .align(Align2::LEFT_CENTER)
                                .desired_width(f32::INFINITY);
                            let mut field = field.ui(ui);
                            if let Some(title) = value_title {
                                field = field.labelled_by(title);
                            }
                            if std::mem::take(&mut self.takes_focus) {
                                field.request_focus();
                            }
                            if field.changed() {
                                self.value = Some(text);
                            }
                        }
                        ListRow::Property { .. } if column == VALUE_COLUMN => {
                            ui.add(Label::new(RichText::new(cell).monospace()).truncate());
                        }
                        ListRow::Property { .. } => {
                            ui.add(Label::new(cell).truncate());
                        }
                    });
                }

                let response = drawn.response();
                response.widget_info(|| {
                    let texts: Vec<&str> = cells.iter().map(String::as_str).filter(|text| !text.is_empty()).collect();

                    WidgetInfo::selected(accesskit::Role::Row, true, is_selected, texts.join(" "))
                });
                if response.clicked() {
                    clicked = Some(drawn_index);
                }
            });
        });

        if let Some(object) = folded {
            if !self.expanded.remove(&object) {
                self.expanded.insert(object);
            }
            return;
        }
        let Some(clicked) = clicked else { return };

        // As in other lists: with Ctrl one more or one less, with Shift all up
        // to the row. A heading stands for all of its section.
        let modifiers = ui.input(|input| input.modifiers);
        let section: Vec<Place> = match &rows[clicked] {
            ListRow::Object(object) => {
                let properties = object.properties.iter().chain(found_early(known, object));

                properties.map(|it| (object.index, it.id())).collect()
            }
            ListRow::ByNumber => apart(known).map(|(object, property)| (object, property.id())).collect(),
            ListRow::Property { object, property, .. } => {
                let place = (*object, property.id());
                let start = self.anchor.and_then(|anchor| rows.iter().position(|row| row.place() == Some(anchor)));

                match start.filter(|_| modifiers.shift) {
                    Some(start) => {
                        let range = &rows[start.min(clicked)..=start.max(clicked)];
                        let places = range.iter().filter_map(ListRow::place).collect::<Vec<_>>();
                        self.select_all(places, modifiers.command);
                    }
                    None if modifiers.command => {
                        if !self.selection.contains(&place) {
                            self.select_all([place], true);
                        } else {
                            self.selection.remove(&place);
                            self.select_all([], true);
                        }
                        self.anchor = Some(place);
                    }
                    // The one that is being changed stays as it is.
                    None if self.selected() == Some(place) => {}
                    None => self.select(place),
                }
                return;
            }
        };
        self.anchor = section.first().copied();
        self.select_all(section, modifiers.command);
    }

    // ================================================================================
    // Memory
    // ================================================================================

    fn show_memory_bar(&mut self, ui: &mut Ui, can_ask: bool) -> Vec<InspectionRequest> {
        text_field(ui, texts().inspect_start, "memory start", &mut self.start, "4000", ADDRESS_WIDTH);
        text_field(ui, texts().inspect_end, "memory end", &mut self.end, "40FF", ADDRESS_WIDTH);
        let address = |text: &str| u32::from_str_radix(text.trim().trim_start_matches("0x"), 16).ok();
        let (start, last) = (address(&self.start), address(&self.end));

        // Until the user chooses one, it is the one that reaches the addresses.
        let service = self.service.unwrap_or(MemoryService::for_address(last.unwrap_or_default()));
        let label = ui.label(texts().monitor_service).id;
        let combo = ComboBox::from_id_salt("memory service").selected_text(service.name());
        let combo = combo.show_ui(ui, |ui| {
            for choice in MemoryService::ALL {
                if ui.selectable_label(choice == service, choice.name()).clicked() {
                    self.service = Some(choice);
                }
            }
        });
        combo.response.labelled_by(label);

        // The last address is one of those that are read.
        let length = start.zip(last).and_then(|(start, last)| last.checked_sub(start)).map(|more| more as usize + 1);
        let area = start.zip(length).map(|(address, length)| Area { service, address, length });
        let area = area.filter(|area| area.length <= MOST_OCTETS && last.is_some_and(|last| last < service.end()));

        let read =
            ui.add_enabled(can_ask && area.is_some(), Button::new(format!("{} {}", icons::READ, texts().send_read)));
        if read.on_disabled_hover_text(texts().inspect_no_area).clicked()
            && let Some(area) = area
        {
            // With another service it can be other memory.
            if self.area.is_some_and(|before| before.service != area.service) {
                self.edits.clear();
            }
            if self.area != Some(area) {
                self.cursor = 0;
                self.is_low = false;
            }
            self.area = Some(area);

            let Area { service, address, length } = area;
            return vec![InspectionRequest::ReadMemory { service, address, length }];
        }

        let finds = Button::new(format!("{} {}", icons::SEARCH, texts().inspect_find_tables));
        let finds = ui.add_enabled(can_ask && self.masks.is_some(), finds);
        let finds = finds.on_hover_text(texts().inspect_find_tables_help);
        if finds.on_disabled_hover_text(texts().inspect_no_masks).clicked()
            && let Some(masks) = self.masks.clone()
        {
            return vec![InspectionRequest::ReadTables(masks)];
        }

        let has_edits = !self.edits.is_empty();
        let writes = ui
            .add_enabled(can_ask && has_edits, Button::new(format!("{} {}", icons::WRITE, texts().send_write)))
            .clicked();
        if ui
            .add_enabled(
                has_edits && !self.is_asking(),
                Button::new(format!("{} {}", icons::UNDO, texts().inspect_discard)),
            )
            .clicked()
        {
            self.edits.clear();
            self.is_low = false;
        }

        match self.area {
            // What did not change is not written again.
            Some(Area { service, .. }) if writes => {
                let runs = runs(&self.edits).into_iter();
                runs.map(|(address, data)| InspectionRequest::WriteMemory { service, address, data }).collect()
            }
            _ => Vec::new(),
        }
    }

    /// The tables that were found. A click shows the octets of one.
    fn show_tables(&mut self, ui: &mut Ui) {
        if self.tables.is_empty() {
            return;
        }

        let mut chosen = None;
        ui.horizontal_wrapped(|ui| {
            for table in &self.tables {
                let Some((start, last)) = extent(table) else { continue };
                let name = format!("{} {start:04X}–{last:04X}", table_label(table.kind));
                let is_shown = self.area.is_some_and(|area| area.address == start);

                if ui.selectable_label(is_shown, name).clicked() {
                    chosen = Some((start, last));
                }
            }
        });
        // Changes that are typed in are of the area that is shown.
        if let Some((start, last)) = chosen
            && self.edits.is_empty()
            && !self.is_asking()
        {
            (self.start, self.end) = (format!("{start:04X}"), format!("{last:04X}"));
            self.area = Some(Area {
                service: MemoryService::for_address(last),
                address: start,
                length: (last - start) as usize + 1,
            });
            self.service = None;
            (self.cursor, self.is_low, self.takes_focus) = (0, false, true);
            ui.ctx().request_repaint();
        }
    }

    fn show_memory(&mut self, ui: &mut Ui, names: &Names) {
        // Not before the answer is there, nor in the frame of a click on a table:
        // it would count as one beside the octets, which takes the focus from
        // them.
        let takes_focus = !self.is_asking() && self.area.is_some() && std::mem::take(&mut self.takes_focus);
        self.show_tables(ui);

        // Of a device that was never asked, there is nothing to draw yet.
        let device = self.device;
        let (Some(area), Some(known)) = (self.area, device.and_then(|device| self.known.get(&device))) else {
            ui.weak(texts().inspect_no_memory_yet);
            return;
        };

        let focus = ui.scope_id().with("octets");
        if takes_focus {
            ui.memory_mut(|memory| memory.request_focus(focus));
        }
        let octets: Vec<Option<u8>> = (area.address..)
            .take(area.length)
            .map(|at| known.memory.octet(area.service, at).value().copied())
            .collect();
        let reason = (area.address..)
            .take(area.length)
            .find_map(|at| known.memory.octet(area.service, at).reason())
            .map(ToOwned::to_owned);
        let has_moved = self.type_octets(ui, focus, area, &octets);

        Panel::bottom("octets").resizable(false).show(ui, |ui| {
            self.show_edits(ui, area, &octets, reason);
            if let Some(meaning) = self.meaning(area.address + self.cursor as u32, names) {
                ui.add(Label::new(meaning).truncate());
            }
        });

        let shown: Vec<u8> = (area.address..)
            .zip(&octets)
            .map(|(at, held)| self.edits.get(&at).copied().or(*held).unwrap_or_default())
            .collect();
        let mask: Vec<u8> = octets.iter().map(|octet| u8::from(octet.is_some())).collect();
        let changed: Vec<bool> = (area.address..).take(area.length).map(|at| self.edits.contains_key(&at)).collect();
        // The user service can lead to other memory.
        let owners = if area.service == MemoryService::UserMemory { Vec::new() } else { self.owners(area) };
        let hex = Hex {
            address: area.address as usize,
            owners: &owners,
            octets: &shown,
            mask: Some(&mask),
            cursor: Some(self.cursor),
            differing: &changed,
            gap: Some(NO_OCTET),
            ..Hex::default()
        };
        if let Some(clicked) = hex.show(ui, has_moved.then_some(self.cursor)) {
            self.cursor = clicked;
            self.is_low = false;
            ui.memory_mut(|memory| memory.request_focus(focus));
        }
    }

    /// What each octet of `area` belongs to.
    fn owners(&self, area: Area) -> Vec<Owner> {
        let mut owners = vec![Owner::Unknown; area.length];
        let tables = self.tables.iter().map(|table| (Owner::Table, table.range));
        let pointers = self.tables.iter().flat_map(|table| table.pointers.iter().map(|range| (Owner::Pointer, *range)));

        for (owner, range) in tables.chain(pointers) {
            if range.location.space() != AddressSpace::StandardMemory {
                continue;
            }
            for at in range.location.start()..range.location.start() + range.size {
                let octet = at.checked_sub(area.address).and_then(|offset| owners.get_mut(offset as usize));
                if let Some(octet) = octet {
                    *octet = owner;
                }
            }
        }

        owners
    }

    /// What the octet at `address` is for, if it is in a table.
    fn meaning(&self, address: u32, names: &Names) -> Option<String> {
        let table = self
            .tables
            .iter()
            .find(|table| extent(table).is_some_and(|(start, last)| (start..=last).contains(&address)))?;
        let offset = address - table.range.location.start();
        let row = table.rows.iter().find(|row| (row.offset..row.offset + row.length).contains(&offset));
        let row = row.map(|row| row_text(&self.tables, row, names));

        // What is in front of the rows is their number.
        Some(format!(
            "{}: {}",
            table_label(table.kind),
            row.unwrap_or_else(|| (texts().inspect_rows)(table.rows.len()))
        ))
    }

    /// Take what is typed over the octets. Returns whether the cursor moved.
    fn type_octets(&mut self, ui: &mut Ui, focus: Id, area: Area, octets: &[Option<u8>]) -> bool {
        ui.interact(ui.max_rect(), focus, Sense::focusable_noninteractive());
        if !ui.memory(|memory| memory.has_focus(focus)) {
            return false;
        }

        // Otherwise egui takes the arrow keys to move the focus itself.
        let arrows = EventFilter { vertical_arrows: true, horizontal_arrows: true, ..EventFilter::default() };
        ui.memory_mut(|memory| memory.set_focus_lock_filter(focus, arrows));

        // Nothing changes under a request, but the focus stays for after it.
        if self.is_asking() {
            return false;
        }

        let before = self.cursor;
        for event in ui.input(|input| input.events.clone()) {
            match event {
                Event::Text(text) => {
                    for digit in text.chars().filter_map(|digit| digit.to_digit(16)) {
                        self.type_digit(area, octets, digit as u8);
                    }
                }
                Event::Paste(text) => {
                    for octet in read_octets(&text).unwrap_or_default() {
                        self.is_low = false;
                        self.type_digit(area, octets, octet >> 4);
                        self.type_digit(area, octets, octet & 0x0F);
                    }
                }
                Event::Key { key, pressed: true, modifiers: Modifiers::NONE, .. } => {
                    self.press(area, key, octets.len() - 1);
                }
                _ => {}
            }
        }

        self.cursor != before
    }

    /// The first digit of an octet, or the second one, which goes on to the
    /// next octet.
    fn type_digit(&mut self, area: Area, octets: &[Option<u8>], digit: u8) {
        // What is replaced has to be known.
        let Some(held) = octets[self.cursor] else { return };
        let at = area.address + self.cursor as u32;
        let present = self.edits.get(&at).copied().unwrap_or(held);
        let new = if self.is_low { present & 0xF0 | digit } else { digit << 4 | present & 0x0F };

        if new == held {
            self.edits.remove(&at);
        } else {
            self.edits.insert(at, new);
        }

        if self.is_low {
            self.cursor = (self.cursor + 1).min(octets.len() - 1);
        }
        self.is_low = !self.is_low;
    }

    fn press(&mut self, area: Area, key: Key, last: usize) {
        let row = self.cursor - self.cursor % IN_A_ROW;
        let to = match key {
            Key::ArrowLeft => self.cursor.saturating_sub(1),
            Key::ArrowRight => self.cursor + 1,
            Key::ArrowUp => self.cursor.checked_sub(IN_A_ROW).unwrap_or(self.cursor),
            Key::ArrowDown if self.cursor + IN_A_ROW <= last => self.cursor + IN_A_ROW,
            Key::Home => row,
            Key::End => row + IN_A_ROW - 1,
            // Back to what the device has.
            Key::Delete => self.cursor,
            Key::Backspace if self.is_low => self.cursor,
            Key::Backspace => self.cursor.saturating_sub(1),
            _ => return,
        };

        self.cursor = to.min(last);
        self.is_low = false;
        if matches!(key, Key::Delete | Key::Backspace) {
            self.edits.remove(&(area.address + self.cursor as u32));
        }
    }

    /// What is about to be written, old and new, and what could not be read.
    fn show_edits(&self, ui: &mut Ui, area: Area, octets: &[Option<u8>], reason: Option<String>) {
        let palette = Palette::from_ui(ui);

        ui.add_space(4.0);
        if let Some(reason) = reason {
            ui.add(Label::new(RichText::new((texts().inspect_gaps)(&reason)).color(palette.warning)).wrap());
        }
        if self.edits.is_empty() {
            let hint = if octets[self.cursor].is_some() { texts().inspect_type } else { texts().inspect_read_first };
            ui.weak(hint);
            return;
        }

        let Some(known) = self.device.and_then(|device| self.known.get(&device)) else { return };
        ScrollArea::vertical().max_height(80.0).show(ui, |ui| {
            for (address, new) in runs(&self.edits) {
                let held = |at| known.memory.octet(area.service, at).value().copied().unwrap_or_default();
                let old: Vec<u8> = (address..).take(new.len()).map(held).collect();

                ui.horizontal_wrapped(|ui| {
                    ui.monospace(format!("{address:04X}"));
                    show_change(ui, &old, &new);
                });
            }
        });
    }
}

/// The first and the last address of a table in the memory.
fn extent(table: &PlacedTable) -> Option<(u32, u32)> {
    let (location, size) = (table.range.location, table.range.size);

    (location.space() == AddressSpace::StandardMemory && size > 0)
        .then(|| (location.start(), location.start() + size - 1))
}

/// What a row of a table says. The names are those of the project, which need not
/// be the one that the device was programmed from.
fn row_text(tables: &[PlacedTable], row: &PlacedRow, names: &Names) -> String {
    let object = |number: u16| format!("{} {number}", texts().object);

    match row.content {
        RowContent::OwnAddress(address) => format!("{} {address}", texts().own_address),
        RowContent::GroupAddress(address) => names.group(address),
        RowContent::Association { object: number, unused: true, .. } => {
            format!("{} {}", texts().unused, object(number))
        }
        RowContent::Association { connection, object: number, .. } => {
            let address =
                connected(tables, connection).map_or_else(|| format!("? ({connection})"), |it| names.group(it));

            format!("{address} {} {}", icons::FORWARD, object(number))
        }
        RowContent::Object { number, flags, .. } => format!("{}, {}", object(number), flag_text(flags)),
        _ => String::new(),
    }
}

/// The sum as the device gave it, the mean, and what that stands for.
fn analog_text(reading: &AnalogReading, mask_version: u16) -> String {
    let measured = (texts().inspect_analog_is)(reading);
    let meaning = match reading.meaning(mask_version) {
        Some(AnalogMeaning::BusVoltage(volts)) => (texts().inspect_bus_voltage)(volts),
        Some(AnalogMeaning::PeiType(pei_type)) => (texts().inspect_pei_type)(pei_type),
        _ => return measured,
    };

    format!("{measured} · {meaning}")
}

fn is_under_way(state: &InspectionState) -> bool {
    *state == InspectionState::UnderWay
}

/// What an overview read, in words. What the device did not give is left out.
fn overview(known: &Snapshot) -> Vec<(String, String)> {
    let about = |object: u16, id: u16| {
        let property = known.property(object, id)?;
        let octets = &property.value.value()?.octets;
        let object_type = known.object(object).and_then(|object| object.object_type.value()).copied();
        let meaning = interpret_property(object_type, id, property.data_type(), octets);

        Some((octets.as_slice(), meaning.unwrap_or_else(|| in_hex(octets))))
    };
    let mut lines = vec![(texts().inspect_mask_label.to_owned(), format!("{:04X}", known.mask_version))];

    if let (Some((&[subnet], _)), Some((&[device], _))) =
        (about(0, pid::device::SUBNET_ADDRESS), about(0, pid::device::DEVICE_ADDRESS))
    {
        lines.push((texts().inspect_device.to_owned(), IndividualAddress([subnet, device]).to_string()));
    }
    let access = match &known.access_level {
        Reading::Read(level) => Some((texts().inspect_access_is)(*level)),
        Reading::Refused(_) | Reading::Failed(_) => Some(texts().inspect_no_access_levels.to_owned()),
        // There was no key to ask with.
        _ => None,
    };
    lines.extend(access.map(|access| (texts().inspect_access_level.to_owned(), access)));
    for (id, name) in ABOUT_DEVICE.into_iter().zip(texts().inspect_about) {
        let Some((octets, text)) = about(0, id) else { continue };
        let text = match (id, octets) {
            (pid::SERIAL_NUMBER, octets) => octets.iter().map(|octet| format!("{octet:02X}")).collect(),
            (pid::device::PROGMODE, &[mode]) if mode & 1 != 0 => texts().on.to_owned(),
            (pid::device::PROGMODE, _) => texts().off.to_owned(),
            _ => text,
        };
        lines.push((name.to_owned(), text));
    }

    for object in &known.objects[known.objects.len().min(1)..] {
        let states = [pid::LOAD_STATE_CONTROL, pid::RUN_STATE_CONTROL, pid::PROGRAM_VERSION];
        let states: Vec<_> = states.into_iter().filter_map(|id| Some(about(object.index, id)?.1)).collect();
        if !states.is_empty() {
            let cells = heading(object);
            lines.push((format!("{} {}", object.index, cells[2]), states.join(", ")));
        }
    }

    lines
}

/// What is to be written to a property: the elements from the first one that
/// changes to the last one.
#[derive(Debug, PartialEq, Eq)]
struct Change {
    start: u16,
    count: u16,
    old: Vec<u8>,
    new: Vec<u8>,
}

impl Change {
    /// What `text` changes in `property`. `None` if nothing.
    ///
    /// # Errors
    ///
    /// It cannot be written, with the reason. That is empty for a text that is
    /// not finished yet.
    fn new(property: &Property, text: &str) -> Result<Option<Self>, String> {
        let new = read_octets(text)?;
        let width = usize::from(property.data_type().element_size(true));
        let whole = |count| Ok(Some(Self { start: 1, count, old: Vec::new(), new: new.clone() }));

        // It is not known where an element ends, so there is only one.
        if width == 0 {
            return whole(1);
        }
        if !new.len().is_multiple_of(width) {
            return Err((texts().inspect_width)(width));
        }
        let count = new.len() / width;
        // Descriptions of some devices have no room for a single value.
        let room = property.description.max_elements.max(1);
        let Some(all) = u16::try_from(count).ok().filter(|count| *count <= room) else {
            return Err((texts().inspect_room)(room));
        };

        // A control is written as a command, and that is not what it holds.
        let held = match &property.value {
            Reading::Read(value) if is_as_written(property) => value,
            _ => return whole(all),
        };
        // The element behind the last one that was read is not a new one.
        if !held.is_whole() && new.len() > held.octets.len() {
            return Err((texts().inspect_partly)(held.read_elements));
        }

        let differs = |index: &usize| {
            let element = index * width..(index + 1) * width;
            held.octets.get(element.clone()) != Some(&new[element])
        };
        let (Some(first), Some(last)) = ((0..count).find(differs), (0..count).rfind(differs)) else {
            return Ok(None);
        };
        let octets = first * width..(last + 1) * width;
        let old_end = octets.end.min(held.octets.len());

        Ok(Some(Self {
            start: first as u16 + 1,
            count: (last - first) as u16 + 1,
            old: held.octets.get(octets.start..old_end).unwrap_or_default().to_vec(),
            new: new[octets].to_vec(),
        }))
    }
}

/// Whether what is read from `property` is also what is written to it.
fn is_as_written(property: &Property) -> bool {
    property.data_type().element_size(true) == property.data_type().element_size(false)
}

/// The text to begin with for a change: what there is now.
fn editable(property: &Property) -> String {
    match &property.value {
        Reading::Read(value) if is_as_written(property) => in_hex(&value.octets),
        _ => String::new(),
    }
}

/// What there is to say of the selected property and its new value.
fn show_notes(ui: &mut Ui, property: &Property, text: Option<&str>, answer: Option<&[u8]>) {
    let palette = Palette::from_ui(ui);

    ui.add_space(4.0);
    if let Some(answer) = answer {
        ui.add(Label::new((texts().inspect_answer)(&in_hex(answer))).wrap());
    }
    if !property.is_described {
        ui.weak(texts().inspect_undescribed);
    }
    if property.is_function() {
        ui.weak(texts().inspect_function_help);
        return;
    }
    if let Reading::Read(value) = &property.value
        && !value.is_whole()
    {
        ui.weak((texts().inspect_elements)(value.read_elements, value.elements));
    }
    if let Some(reason) = property.value.reason() {
        ui.add(Label::new(RichText::new(reason).weak()).wrap());
    }

    match text.map(|text| Change::new(property, text)) {
        Some(Ok(Some(change))) => {
            ScrollArea::vertical().max_height(80.0).show(ui, |ui| show_change(ui, &change.old, &change.new));
        }
        Some(Err(problem)) if !problem.is_empty() => {
            ui.colored_label(palette.warning, problem);
        }
        _ => {
            ui.weak(texts().inspect_edit);
        }
    }

    if let (Some(text), Reading::Read(value)) = (text, &property.value)
        && is_as_written(property)
        && read_octets(text).is_ok_and(|new| new.len() < value.octets.len())
    {
        ui.colored_label(palette.warning, texts().inspect_fewer);
    }
}

/// Octets that follow each other are written together.
fn runs(edits: &BTreeMap<u32, u8>) -> Vec<(u32, Vec<u8>)> {
    let mut runs: Vec<(u32, Vec<u8>)> = Vec::new();

    for (&address, &octet) in edits {
        match runs.last_mut() {
            Some((start, octets)) if *start + octets.len() as u32 == address => octets.push(octet),
            _ => runs.push((address, vec![octet])),
        }
    }

    runs
}

/// What there is, and what will be there instead.
fn show_change(ui: &mut Ui, old: &[u8], new: &[u8]) {
    ui.horizontal_wrapped(|ui| {
        ui.monospace(in_hex(old));
        // The font of the octets has no icons.
        ui.label(icons::BECOMES);
        ui.monospace(in_hex(new));
    });
}

/// A property, by the index of its object and its number.
type Place = (u16, u16);

/// A row of the list of properties.
enum ListRow<'a> {
    Object(&'a Object),
    /// The heading of those that are not under their object.
    ByNumber,
    Property {
        object: u16,
        object_type: Option<InterfaceObjectType>,
        /// Its place in the object, if the object lists it.
        index: Option<usize>,
        /// It is not under its object, and has to say which one that is.
        is_apart: bool,
        property: &'a Property,
    },
}

impl ListRow<'_> {
    /// The object and the property that it is for.
    fn place(&self) -> Option<Place> {
        match self {
            Self::Property { object, property, .. } => Some((*object, property.id())),
            _ => None,
        }
    }

    fn cells(&self) -> Cells {
        match *self {
            Self::Object(object) => heading(object),
            Self::ByNumber => {
                let mut cells = Cells::default();
                cells[2] = texts().inspect_by_number.to_owned();

                cells
            }
            Self::Property { object, object_type, index, is_apart, property } => {
                // The place is not known before the object lists it.
                let place = match index {
                    Some(index) => index.to_string(),
                    None if is_apart => (texts().inspect_of_object)(object),
                    None => String::new(),
                };

                cells_of(place, object_type, property)
            }
        }
    }
}

/// Whether `property` can be shown under `object`, which does not list it (yet).
/// Once the object was scanned to its end, it is known not to belong there.
fn is_found_early(object: &Object, property: &Property) -> bool {
    property.is_described && !object.has_all_properties
}

/// The properties of `object` that are known before a scan got to them, such as
/// those of the overview.
fn found_early<'a>(known: &'a Snapshot, object: &Object) -> Vec<&'a Property> {
    let of_object =
        known.unlisted().filter(|(index, property)| *index == object.index && is_found_early(object, property));
    let mut properties: Vec<_> = of_object.map(|(_, property)| property).collect();
    properties.sort_by_key(|property| property.id());

    properties
}

/// The properties that are under no object.
fn apart(known: &Snapshot) -> impl Iterator<Item = (u16, &Property)> {
    known
        .unlisted()
        .filter(|(index, property)| known.object(*index).is_none_or(|object| !is_found_early(object, property)))
}

fn heading(object: &Object) -> Cells {
    let mut cells = Cells::default();
    cells[0] = object.index.to_string();
    match &object.object_type {
        Reading::Read(object_type) => {
            cells[1] = u16::from(*object_type).to_string();
            cells[2] = object_type.to_string();
        }
        other => cells[2] = state_of(other),
    }
    // Else it looks as if there was nothing more.
    if !object.has_all_properties {
        cells[3] = texts().inspect_not_all.to_owned();
    }

    cells
}

fn cells_of(place: String, object_type: Option<InterfaceObjectType>, property: &Property) -> Cells {
    let PropertyDescription { property_id, pdt, max_elements, writable, read_level, write_level } =
        property.description;
    let (raw, meaning) = match &property.value {
        _ if property.is_function() => (String::new(), texts().inspect_function.to_owned()),
        Reading::Read(value) if value.octets.is_empty() => (String::new(), texts().inspect_empty.to_owned()),
        Reading::Read(value) => {
            let shown = &value.octets[..value.octets.len().min(OCTETS_IN_LIST)];
            let rest = if shown.len() < value.octets.len() || !value.is_whole() { " …" } else { "" };
            let meaning = interpret_property(object_type, property_id, property.data_type(), &value.octets);

            (in_hex(shown) + rest, meaning.unwrap_or_default())
        }
        Reading::NotRead => (String::new(), String::new()),
        other => (NO_OCTET.to_owned(), state_of(other)),
    };

    let described = |text: String| if property.is_described { text } else { String::new() };

    [
        place,
        property_id.to_string(),
        pid::name(object_type, property_id).unwrap_or_default().to_owned(),
        match property.data_type().name() {
            _ if !property.is_described => String::new(),
            Some(name) => format!("{pdt} {name}"),
            None => pdt.to_string(),
        },
        described(read_level.to_string()),
        described(if writable { write_level.to_string() } else { "–".to_owned() }),
        described(max_elements.to_string()),
        property.value.value().map(|value| value.elements.to_string()).unwrap_or_default(),
        raw,
        meaning,
    ]
}

/// Why there is no value.
fn state_of<T>(reading: &Reading<T>) -> String {
    match reading {
        Reading::Refused(_) => texts().inspect_refused.to_owned(),
        Reading::Failed(reason) => (texts().inspect_failed)(reason),
        Reading::Withheld => texts().inspect_withheld.to_owned(),
        _ => texts().inspect_not_read.to_owned(),
    }
}

fn in_hex(octets: &[u8]) -> String {
    let rows = octets.chunks(IN_A_ROW).map(|row| row.iter().map(|octet| format!("{octet:02X}")).collect::<Vec<_>>());

    rows.map(|row| row.join(" ")).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn octets_beside_each_other_are_written_together() {
        let edits = BTreeMap::from([(0x10, 1), (0x11, 2), (0x13, 3)]);

        assert_eq!(runs(&edits), [(0x10, vec![1, 2]), (0x13, vec![3])]);
        assert!(runs(&BTreeMap::new()).is_empty());
    }

    #[test]
    fn a_voltage_is_told_only_where_it_is_known() {
        let reading = AnalogReading::new(1, 8, 1523);

        assert_eq!(analog_text(&reading, 0x0021), "Channel 1: sum 1523, mean 190.4 · about 28.6 V");
        assert_eq!(analog_text(&reading, 0x0705), "Channel 1: sum 1523, mean 190.4");
    }
}
