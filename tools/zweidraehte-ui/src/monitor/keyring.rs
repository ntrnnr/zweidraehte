//! The keys that are known, and the sequence numbers that go with them.
//!
//! Keys are hidden until the user asks for them, as somebody may look over the
//! shoulder. They can be copied without that.
//!
//! TODO: The access keys of a project, which are no keys of Data Secure.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use eframe::egui::{Align, Button, Frame, Label, Layout, Margin, Panel, RichText, Sense, Ui, WidgetInfo, accesskit};
use egui_extras::{Column as TableColumn, TableBuilder};
use zweidraehte_client::IndividualAddress;
use zweidraehte_dissect::{KeyKind, KnownKey};
use zweidraehte_editor::Session;
use zweidraehte_editor::monitor::{
    InspectedDevice, IpCredentialKind, ListedDevice, SequenceBehind, StoredSequences, SynchronizedSequences,
};

use super::device::DevicePage;
use super::protection::Protection;
use super::synchronization::Outcome;
use crate::home::project_name;
use crate::icons;
use crate::language::texts;
use crate::secrets::KeyringUse;
use crate::theme::Palette;
use crate::widgets::{message_bar, tab_button};
use crate::workspace::Message;

const ROW_HEIGHT: f32 = 24.0;
/// Room for 32 digits.
const KEY_WIDTH: f32 = 270.0;
const ADDRESS_WIDTH: f32 = 80.0;
const NAME_WIDTH: f32 = 220.0;

/// As long for all of them, since the length of a password says something.
const HIDDEN: &str = "••••••••••••";

/// How often the sequence numbers are read at most. Each telegram that is
/// secured changes them.
const NUMBERS_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Default)]
pub struct KeyringPage {
    tab: Tab,
    shows_keys: bool,
    selected: BTreeSet<IndividualAddress>,
    numbers: Numbers,
    /// What came of the last import or export.
    message: Option<Message>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Tab {
    #[default]
    Devices,
    Groups,
    Ip,
}

/// The sequence numbers in the files of the project.
#[derive(Default)]
struct Numbers {
    project: Option<PathBuf>,
    written: Option<SystemTime>,
    stored: Option<StoredSequences>,
    read: Option<Instant>,
    /// There are newer ones, which are read a little later.
    is_outdated: bool,
    /// Why the last reading failed.
    problem: Option<String>,
}

/// What the user wants from the page.
pub enum KeyringAction {
    /// Bring the stored numbers of these devices up to date. `accepted` is the
    /// lower number of the only one.
    Synchronize {
        devices: Vec<InspectedDevice>,
        accepted: Option<SequenceBehind>,
    },
    Stop,
    /// Look into a file, without a project taking anything from it.
    OpenFile,
    /// Have the project import keys, or export its own.
    Exchange(KeyringUse),
}

#[derive(Default)]
struct Row {
    cells: Vec<Cell>,
    /// Devices can be selected.
    device: Option<IndividualAddress>,
    is_selected: bool,
    /// What can be copied, with its name.
    secrets: Vec<(String, String)>,
}

#[derive(Default)]
struct Cell {
    text: String,
    look: Look,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Look {
    #[default]
    Plain,
    Weak,
    Secret,
    Warning,
    Error,
}

/// What was done with a row.
enum RowAction {
    Select { device: IndividualAddress, adds: bool },
    SynchronizeWith(InspectedDevice),
}

impl Numbers {
    fn follow(&mut self, project: Option<&Session>) {
        let path = project.map(|session| session.editor().path());
        if self.project.as_deref() != path {
            *self = Self { project: path.map(ToOwned::to_owned), ..Self::default() };
        }

        let Some(session) = project else { return };
        let written = session.editor().sequences_written();
        self.is_outdated = written != self.written;
        if !self.is_outdated || self.read.is_some_and(|read| read.elapsed() < NUMBERS_INTERVAL) {
            return;
        }

        self.read = Some(Instant::now());
        match session.editor().stored_sequences() {
            Ok(stored) => {
                self.stored = stored;
                self.written = written;
                self.is_outdated = false;
                self.problem = None;
            }
            // It is tried again, as the file may be written to just now.
            Err(error) => self.problem = Some(error.to_string()),
        }
    }

    fn of(&self, device: &ListedDevice<'_>) -> Option<u64> {
        let stored = self.stored.as_ref().zip(device.serial).and_then(|(stored, serial)| stored.devices.get(&serial));

        stored.copied().or(device.next_sequence)
    }
}

impl KeyringPage {
    /// Take the sequence numbers from `project`, if there are other ones.
    pub fn know(&mut self, project: Option<&Session>) {
        self.numbers.follow(project);
    }

    pub fn tell(&mut self, message: Message) {
        self.message = Some(message);
    }

    /// Draw the tabs of the page, which are in the head of its pane.
    pub fn show_tabs(&mut self, ui: &mut Ui) {
        for (tab, icon, name) in [
            (Tab::Devices, icons::DEVICE, texts().devices),
            (Tab::Groups, icons::GROUP_ADDRESSES, texts().group_addresses),
            (Tab::Ip, icons::IP_SECURITY, texts().ip_security),
        ] {
            if tab_button(ui, self.tab == tab, icon, name, None).clicked() {
                self.tab = tab;
            }
        }
    }

    /// Draw the page below its tabs. `project` is where the keys are from,
    /// except those of opened files. `asker` is who asks devices.
    pub fn show(
        &mut self,
        ui: &mut Ui,
        protection: Protection<'_>,
        project: Option<&Path>,
        asker: &DevicePage,
        is_connected: bool,
    ) -> Option<KeyringAction> {
        if self.numbers.is_outdated {
            ui.ctx().request_repaint_after(NUMBERS_INTERVAL);
        }

        let palette = Palette::from_ui(ui);
        let toolbar = Frame::new().fill(palette.panel).inner_margin(Margin::symmetric(8, 5));
        let tools = toolbar.show(ui, |ui| {
            ui.set_width(ui.available_width());

            ui.horizontal_wrapped(|ui| self.show_tools(ui, protection, project, asker, is_connected)).inner
        });
        let mut action = tools.inner;

        let message = self.message.as_ref().map(|message| match message {
            Message::Problem(text) => (icons::PROBLEM, palette.error, text),
            Message::Notice(text) => (icons::INFORMATION, palette.text, text),
        });
        if let Some((icon, colour, text)) = message
            && message_bar(ui, "keyring message", icon, colour, text)
        {
            self.message = None;
        }

        let can_ask = is_connected && asker.is_free() && protection.has_numbers();
        if self.tab == Tab::Devices
            && let [device] = self.selected.iter().copied().collect::<Vec<_>>()[..]
            && let Some(Outcome::Behind(behind)) = asker.outcome(device)
        {
            Panel::bottom("lower number").resizable(false).show(ui, |ui| {
                let question = (texts().inspect_behind)(behind.reported);
                ui.add(Label::new(RichText::new(question).color(palette.warning)).wrap());

                if ui.add_enabled(can_ask, Button::new(texts().accept_lower_number)).clicked() {
                    let devices = likeliest(protection, [device]);
                    action = Some(KeyringAction::Synchronize { devices, accepted: Some(*behind) });
                }
            });
        }

        let (rows, titles, widths) = match self.tab {
            Tab::Devices => {
                let widths = &[ADDRESS_WIDTH, NAME_WIDTH, 120.0, KEY_WIDTH, KEY_WIDTH, 110.0][..];

                (self.devices(protection, asker), &texts().keyring_devices[..], widths)
            }
            Tab::Groups => (groups(protection), &texts().keyring_groups[..], &[ADDRESS_WIDTH, NAME_WIDTH, 80.0][..]),
            Tab::Ip => (credentials(protection), &texts().keyring_ip[..], &[ADDRESS_WIDTH, NAME_WIDTH, 260.0][..]),
        };
        if rows.is_empty() {
            ui.centered_and_justified(|ui| ui.weak(texts().keyring_empty));
            return action;
        }

        match self.show_table(ui, &rows, titles, widths, protection, can_ask) {
            Some(RowAction::Select { device, adds }) => {
                if !adds {
                    self.selected.clear();
                }
                // A second click with the key takes it away again.
                if !self.selected.insert(device) {
                    self.selected.remove(&device);
                }
            }
            Some(RowAction::SynchronizeWith(device)) => {
                action = Some(KeyringAction::Synchronize { devices: vec![device], accepted: None });
            }
            None => {}
        }

        action
    }

    fn show_tools(
        &mut self,
        ui: &mut Ui,
        protection: Protection<'_>,
        project: Option<&Path>,
        asker: &DevicePage,
        is_connected: bool,
    ) -> Option<KeyringAction> {
        let mut action = None;

        if ui.button(format!("{} {}", icons::OPEN, texts().monitor_keys_open)).clicked() {
            action = Some(KeyringAction::OpenFile);
        }

        let name = project.map(project_name).unwrap_or_default();
        for (does, icon, text, help) in [
            (KeyringUse::Import, icons::IMPORT, texts().import, (texts().keyring_import_help)(&name)),
            (KeyringUse::Export, icons::EXPORT, texts().export, (texts().keyring_export_help)(&name)),
        ] {
            let button = ui.add_enabled(project.is_some(), Button::new(format!("{icon} {text}")));
            let button = button.on_hover_text(help).on_disabled_hover_text(texts().keyring_needs_project);
            if button.clicked() {
                action = Some(KeyringAction::Exchange(does));
            }
        }
        let (icon, name) = if self.shows_keys {
            (icons::HIDE, texts().monitor_hide_keys)
        } else {
            (icons::REVEAL, texts().monitor_show_keys)
        };
        if ui.button(format!("{icon} {name}")).clicked() {
            self.shows_keys = !self.shows_keys;
        }
        if self.tab != Tab::Devices {
            return action;
        }
        ui.separator();

        let reason = if !protection.has_numbers() { texts().send_no_numbers } else { texts().inspect_not_connected };
        let can_ask = is_connected && asker.is_free() && protection.has_numbers();
        let secured = protection.keys.secured_devices();
        self.selected.retain(|device| secured.contains(device));

        for (name, help, devices) in [
            (texts().inspect_synchronize, texts().inspect_synchronize_help, &self.selected),
            (texts().inspect_synchronize_all, texts().inspect_synchronize_all_help, &secured),
        ] {
            let button = Button::new(format!("{} {name}", icons::RELOAD));
            let button = ui.add_enabled(can_ask && !devices.is_empty(), button).on_hover_text(help);
            let button =
                if is_connected && protection.has_numbers() { button } else { button.on_disabled_hover_text(reason) };

            if button.clicked() {
                let devices = likeliest(protection, devices.iter().copied());
                action = Some(KeyringAction::Synchronize { devices, accepted: None });
            }
        }

        if let Some(progress) = asker.progress() {
            ui.weak(progress);
        }
        if asker.synchronizing().is_some() && ui.button(format!("{} {}", icons::STOP, texts().inspect_stop)).clicked() {
            action = Some(KeyringAction::Stop);
        }
        // There is one for everybody, so it is in no row.
        if let Some(stored) = &self.numbers.stored {
            ui.separator();
            ui.label((texts().our_next_number)(stored.ours));
        }

        if let Some(problem) = &self.numbers.problem {
            ui.colored_label(Palette::from_ui(ui).error, problem);
        }

        action
    }

    fn devices(&self, protection: Protection<'_>, asker: &DevicePage) -> Vec<Row> {
        let mut rows = Vec::new();

        for device in protection.keys.devices() {
            let is_selected = device.address.is_some_and(|address| self.selected.contains(&address));
            let is_asked = device.address.is_some() && device.address == asker.synchronizing();
            let mut tool_keys = device.keys.iter().filter(|key| key.name.kind == KeyKind::ToolKey);
            let mut fdsks = device.keys.iter().filter(|key| key.name.kind == KeyKind::Fdsk);
            let mut is_first = true;

            // The present keys, and a row for each that was replaced or that
            // another file says.
            loop {
                let (tool_key, fdsk) = (tool_keys.next(), fdsks.next());
                if !is_first && tool_key.is_none() && fdsk.is_none() {
                    break;
                }

                let keys = [tool_key, fdsk];
                let mut cells = if is_first {
                    let address = device.address.map(|address| address.to_string()).unwrap_or_default();
                    let name = device.address.and_then(|address| protection.names.device_name(address));
                    let serial = device.serial.map(|serial| hexadecimal(&serial)).unwrap_or_default();

                    vec![Cell::plain(address), Cell::plain(name.unwrap_or_default()), Cell::plain(serial)]
                } else {
                    let is_replaced = keys.iter().flatten().all(|key| key.name.is_replaced);
                    let note = if is_replaced { texts().key_replaced } else { "" };

                    vec![Cell::default(), Cell { text: note.to_owned(), look: Look::Weak }, Cell::default()]
                };
                cells.extend(keys.map(|key| key.map(Cell::key).unwrap_or_default()));
                if is_first {
                    cells.push(Cell::plain(self.numbers.of(&device).map(|next| next.to_string()).unwrap_or_default()));
                    let outcome = device.address.and_then(|address| asker.outcome(address));
                    cells.push(result(outcome, is_asked));
                }

                rows.push(Row {
                    cells,
                    device: device.address,
                    is_selected,
                    secrets: keys.into_iter().flatten().map(named).collect(),
                });
                is_first = false;
            }
        }

        rows
    }

    fn show_table(
        &self,
        ui: &mut Ui,
        rows: &[Row],
        titles: &[&'static str],
        widths: &[f32],
        protection: Protection<'_>,
        can_ask: bool,
    ) -> Option<RowAction> {
        let palette = Palette::from_ui(ui);
        let mut action = None;

        let mut table = TableBuilder::new(ui)
            .id_salt(("known keys", titles.len(), titles[0]))
            .striped(true)
            .resizable(true)
            .sense(Sense::click())
            .cell_margin(Margin::symmetric(4, 0))
            .auto_shrink(false)
            .min_scrolled_height(0.0)
            .max_scroll_height(f32::INFINITY)
            .cell_layout(Layout::left_to_right(Align::Center));
        for width in widths {
            table = table.column(TableColumn::initial(*width).at_least(24.0).clip(true));
        }
        let table = table.column(TableColumn::remainder().at_least(120.0).clip(true));

        let table = table.header(ROW_HEIGHT, |mut header| {
            for title in titles {
                let (_, response) = header.col(|ui| {
                    ui.add(Label::new(RichText::new(*title).strong()).truncate());
                });
                response.widget_info(|| WidgetInfo::labeled(accesskit::Role::ColumnHeader, true, *title));
            }
        });
        table.body(|body| {
            body.rows(ROW_HEIGHT, rows.len(), |mut drawn| {
                let row = &rows[drawn.index()];
                drawn.set_selected(row.is_selected);

                let text_of = |cell: &Cell| match cell.look {
                    Look::Secret if !self.shows_keys => HIDDEN.to_owned(),
                    _ => cell.text.clone(),
                };
                // A replaced key has fewer cells.
                for column in 0..titles.len() {
                    drawn.col(|ui| {
                        let Some(cell) = row.cells.get(column) else { return };
                        let text = RichText::new(text_of(cell));

                        ui.add(
                            Label::new(match cell.look {
                                Look::Plain => text,
                                Look::Weak => text.weak(),
                                Look::Secret => text.monospace(),
                                Look::Warning => text.color(palette.warning),
                                Look::Error => text.color(palette.error),
                            })
                            .truncate(),
                        );
                    });
                }

                let response = drawn.response();
                response.widget_info(|| {
                    let texts: Vec<_> = row.cells.iter().map(text_of).filter(|text| !text.is_empty()).collect();

                    WidgetInfo::selected(accesskit::Role::Row, true, row.is_selected, texts.join(" "))
                });
                if let Some(device) = row.device
                    && response.clicked()
                {
                    let adds = response.ctx.input(|input| input.modifiers.command);
                    action = Some(RowAction::Select { device, adds });
                }

                response.context_menu(|ui| {
                    for (name, secret) in &row.secrets {
                        if ui.button(format!("{} {}", icons::COPY, (texts().copy_named)(name))).clicked() {
                            ui.ctx().copy_text(secret.clone());
                        }
                    }

                    // The likeliest key is wrong for a device that was reset, or
                    // that has not been programmed with its new one.
                    let Some(address) = row.device else { return };
                    for (key, credential) in protection.keys.credentials(address) {
                        let name = (texts().synchronize_with)(&(texts().send_key)(&key));
                        let button = Button::new(format!("{} {name}", icons::RELOAD));
                        if ui.add_enabled(can_ask, button).clicked() {
                            action = Some(RowAction::SynchronizeWith(InspectedDevice { address, credential }));
                        }
                    }
                });
            });
        });

        action
    }
}

impl Cell {
    fn plain(text: impl Into<String>) -> Self {
        Self { text: text.into(), look: Look::Plain }
    }

    fn key(key: &KnownKey<'_>) -> Self {
        Self { text: hexadecimal(key.key), look: Look::Secret }
    }
}

fn hexadecimal(octets: &[u8]) -> String {
    octets.iter().map(|octet| format!("{octet:02X}")).collect()
}

/// What a key is copied by.
fn named(key: &KnownKey<'_>) -> (String, String) {
    ((texts().send_key)(&key.name), hexadecimal(key.key))
}

/// `devices` with the key that each most likely has now.
fn likeliest(protection: Protection<'_>, devices: impl IntoIterator<Item = IndividualAddress>) -> Vec<InspectedDevice> {
    let devices = devices.into_iter().filter_map(|address| {
        let (_, credential) = protection.keys.credentials(address).into_iter().next()?;

        Some(InspectedDevice { address, credential })
    });

    devices.collect()
}

fn result(outcome: Option<&Outcome>, is_asked: bool) -> Cell {
    match outcome {
        _ if is_asked => Cell { text: texts().inspect_under_way.to_owned(), look: Look::Weak },
        Some(Outcome::Synchronized(sequences)) => Cell::plain(synchronized(sequences)),
        Some(Outcome::Behind(_)) => Cell { text: texts().security_behind.to_owned(), look: Look::Warning },
        Some(Outcome::Failed(reason)) => Cell { text: reason.clone(), look: Look::Error },
        None => Cell::default(),
    }
}

/// Which numbers were raised, if any were.
fn synchronized(sequences: &SynchronizedSequences) -> String {
    let raised =
        |(before, after): (u64, u64)| (before != after).then(|| format!("{before} {} {after}", icons::BECOMES));
    let its = sequences.device.and_then(raised);
    let ours = raised(sequences.ours).map(|raised| (texts().ours_raised)(&raised));

    let parts = [Some(texts().security_synchronized.to_owned()), its, ours];
    parts.into_iter().flatten().collect::<Vec<_>>().join(" · ")
}

fn groups(protection: Protection<'_>) -> Vec<Row> {
    let mut rows = Vec::new();

    for group in protection.keys.groups() {
        let is_secured = if group.is_secured { texts().yes } else { texts().no };
        let place = [
            Cell::plain(group.address.to_string()),
            Cell::plain(protection.names.group_name(group.address).unwrap_or_default()),
            Cell::plain(is_secured),
        ];
        if group.keys.is_empty() {
            let missing = Cell { text: texts().key_missing.to_owned(), look: Look::Warning };
            rows.push(Row { cells: place.into_iter().chain([missing]).collect(), ..Row::default() });
            continue;
        }

        let mut place = Some(place);
        for key in &group.keys {
            let note = if key.name.is_replaced { texts().key_replaced } else { "" };
            let place = place.take().unwrap_or_else(|| {
                [Cell::default(), Cell { text: note.to_owned(), look: Look::Weak }, Cell::default()]
            });

            rows.push(Row {
                cells: place.into_iter().chain([Cell::key(key)]).collect(),
                secrets: vec![named(key)],
                ..Row::default()
            });
        }
    }

    rows
}

fn credentials(protection: Protection<'_>) -> Vec<Row> {
    let row = |credential: &zweidraehte_editor::monitor::IpCredential| {
        let kind = match credential.kind {
            IpCredentialKind::BackboneKey => texts().backbone_key.to_owned(),
            IpCredentialKind::AuthenticationCode => texts().authentication_code.to_owned(),
            IpCredentialKind::ManagementPassword => texts().management_password.to_owned(),
            IpCredentialKind::TunnelPassword { user, tunnel } => (texts().tunnel_password)(user, tunnel),
            _ => String::new(),
        };
        let name = credential.device.and_then(|device| protection.names.device_name(device));
        let secret = credential.text.as_str().unwrap_or_default().to_owned();

        Row {
            cells: vec![
                Cell::plain(credential.device.map(|device| device.to_string()).unwrap_or_default()),
                Cell::plain(name.unwrap_or_default()),
                Cell::plain(kind.clone()),
                Cell { text: secret.clone(), look: Look::Secret },
            ],
            secrets: vec![(kind, secret)],
            ..Row::default()
        }
    };

    protection.keys.ip_credentials().iter().map(row).collect()
}
