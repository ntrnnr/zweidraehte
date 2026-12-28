//! The keys, certificates and passwords of a project, as its owner may see
//! and change them.
//!
//! They are in a file of their own and not in the project's source. An edit of
//! them is stored at once, and there is nothing to save or undo.

use std::num::NonZeroU8;
use std::path::{Path, PathBuf};

use eframe::egui::{RichText, Ui};
use zweidraehte_editor::ip::tunnel_address;
use zweidraehte_editor::keyring::KeyringImportSummary;
use zweidraehte_editor::keys::EditableKey;
use zweidraehte_editor::{Session, error_message};
use zweidraehte_project::{
    IpServiceSecurity, KeyEpoch, Medium, ProjectDevice, ProjectDeviceId, SpelledCredential, format_serial, parse_fdsk,
    parse_password, random_key,
};

use crate::certificates;
use crate::contents::{label_of, name_or};
use crate::dialog::{self, Choice, Heading, Question, Reason, field};
use crate::icons;
use crate::key_change::is_secured;
use crate::language::texts;
use crate::navigation::Item;
use crate::operations::label_of_devices;
use crate::theme::Palette;

/// The user of a device that programs it.
const MANAGEMENT: NonZeroU8 = NonZeroU8::MIN;

// ================================================================================
// What there is to show
// ================================================================================

/// The keys of the item that is shown.
///
/// They are read once and not for each picture, since they are in a file.
#[derive(Default)]
pub struct StoredKeys {
    /// The item and the revision of the project they were read for.
    of: Option<(Item, u64)>,
    keys: Vec<(EditableKey, SpelledCredential)>,
    /// A key that was changed, and the devices that do not have it yet.
    pending: Option<(EditableKey, Vec<ProjectDeviceId>)>,
    /// Why they cannot be read. That is not the same as having none.
    problem: Option<String>,
}

impl StoredKeys {
    /// Read them again the next time, as after something was stored.
    pub fn forget(&mut self) {
        *self = Self::default();
    }

    pub fn read(&mut self, session: &Session, item: &Item) {
        let of = Some((item.clone(), session.editor().revision()));
        if self.of == of {
            return;
        }
        self.forget();
        self.of = of;

        let keys: Vec<_> = keys_of(session, item).into_iter().map(|row| row.key).collect();
        match session.editor().stored_keys(&keys) {
            Ok(stored) => {
                let known = keys.into_iter().zip(stored);
                self.keys = known.filter_map(|(key, stored)| Some((key, stored?))).collect();
            }
            Err(error) => self.problem = Some(error_message(&error)),
        }

        self.pending = self.keys.iter().map(|(key, _)| key).find(|key| is_only_for_tools(key)).and_then(|key| {
            // If the file cannot be read, that is said above.
            let devices = session.editor().devices_with_other_key(key).unwrap_or_default();
            (!devices.is_empty()).then(|| (key.clone(), devices))
        });
    }

    /// What to say of `key` while it still has to be written to a device in
    /// place of another.
    pub fn pending_note(&self, session: &Session, key: &EditableKey) -> Option<String> {
        let (_, devices) = self.pending.as_ref().filter(|(pending, _)| pending == key)?;

        Some(match key {
            EditableKey::DeviceToolKey(_) => texts().written_on_download.to_owned(),
            _ => (texts().still_have_previous)(&label_of_devices(session, devices)),
        })
    }

    pub fn problem(&self) -> Option<&str> {
        self.problem.as_deref()
    }

    pub fn get(&self, key: &EditableKey) -> Option<&SpelledCredential> {
        self.keys.iter().find(|(stored, _)| stored == key).map(|(_, stored)| stored)
    }
}

/// One key that an item can have.
pub struct KeyRow {
    pub key: EditableKey,
    pub label: String,
    /// Whether to show it while there is none.
    pub is_wanted: bool,
    /// What it says while there is none.
    pub missing: &'static str,
}

impl KeyRow {
    fn new(key: EditableKey, label: impl Into<String>, is_wanted: bool, missing: &'static str) -> Self {
        Self { key, label: label.into(), is_wanted, missing }
    }
}

pub fn keys_of(session: &Session, item: &Item) -> Vec<KeyRow> {
    let project = session.editor().project();

    match item {
        Item::Project => vec![KeyRow::new(EditableKey::AccessKey(None), texts().access_key, true, texts().not_set)],

        Item::Segment(at) => {
            let Some(line) = project.segment(*at).filter(|line| line.medium == Medium::Ip) else { return Vec::new() };
            let is_secured = line.ip.and_then(|ip| ip.routing) == Some(IpServiceSecurity::Secure);

            vec![KeyRow::new(EditableKey::BackboneKey, texts().backbone_key, is_secured, texts().made_on_save)]
        }

        Item::Net(id) => {
            // The present key is always the one that is meant, whatever the epoch.
            let key = EditableKey::GroupKey { net: id.clone(), epoch: KeyEpoch(1) };

            vec![KeyRow::new(key, texts().group_key, is_secured(session, id), texts().made_on_save)]
        }

        Item::Device(id) => project.devices.get(id).map(|device| keys_of_device(session, device)).unwrap_or_default(),

        Item::Certificate(key) => vec![KeyRow::new(key.clone(), texts().certificate, true, texts().not_set)],

        _ => Vec::new(),
    }
}

fn keys_of_device(session: &Session, device: &ProjectDevice) -> Vec<KeyRow> {
    let id = &device.id;
    let is_on = device.data_secure.is_enabled();
    let has_it = session.editor().device(id).is_some_and(|product| product.view().product_supports_data_secure());

    let mut rows = vec![
        KeyRow::new(EditableKey::DeviceFdsk(id.clone()), texts().certificate, is_on || has_it, texts().not_set),
        KeyRow::new(EditableKey::DeviceToolKey(id.clone()), texts().tool_key, is_on, texts().made_on_download),
        KeyRow::new(EditableKey::AccessKey(Some(id.clone())), texts().access_key, true, texts().key_of_project),
    ];

    let Some(ip) = device.ip.as_ref().filter(|ip| !ip.password_users.is_empty()) else { return rows };
    let password = |user| EditableKey::IpPassword { device: id.clone(), user };
    let made = texts().made_on_save;

    rows.push(KeyRow::new(EditableKey::AuthenticationCode(id.clone()), texts().authentication_code, true, made));
    rows.push(KeyRow::new(password(MANAGEMENT), texts().management_password, true, made));

    for user in ip.security.iter().flat_map(|security| &security.tunnelling_users) {
        let tunnel = tunnel_address(device.address, &ip.additional_individual_addresses, user.address_index);

        if let Some(tunnel) = tunnel {
            rows.push(KeyRow::new(password(user.user_id), (texts().password_for)(&tunnel.to_string()), true, made));
        }
    }

    rows
}

// ================================================================================
// Entering a key
// ================================================================================

/// Whether nobody ever types `key` into anything but a tool. Such a key can be
/// made up, and a device gets it with a load.
fn is_only_for_tools(key: &EditableKey) -> bool {
    matches!(key, EditableKey::DeviceToolKey(_) | EditableKey::GroupKey { .. } | EditableKey::BackboneKey)
}

/// The dialog for one key.
pub struct KeyForm {
    item: Item,
    key: EditableKey,
    /// Whether another one is there, which this one replaces.
    replaces: bool,
    title: String,
    text: String,
    problem: Option<String>,
    wants_focus: bool,
}

impl KeyForm {
    /// `None` where the item is gone, or no longer has such a key.
    pub fn new(session: &Session, item: &Item, key: EditableKey, replaces: bool) -> Option<Self> {
        let row = keys_of(session, item).into_iter().find(|row| row.key == key)?;
        let title = format!("{}: {}", row.label, label_of(session, item).1);

        Some(Self { item: item.clone(), key, replaces, title, text: String::new(), problem: None, wants_focus: true })
    }

    /// The serial number in the certificate that is typed.
    fn serial(&self) -> Option<[u8; 6]> {
        if !matches!(self.key, EditableKey::DeviceFdsk(_) | EditableKey::Certificate(_)) {
            return None;
        }

        parse_fdsk(self.text.trim()).ok()?.serial
    }

    fn device_serial(&self, session: &Session) -> Option<[u8; 6]> {
        certificates::serial_of(session.editor().project(), &self.key)
    }

    /// What is wrong with the text, if anything is.
    fn check(&self, session: &Session) -> Result<(), String> {
        self.key.check(self.text.trim()).map_err(|_| self.rule().to_owned())?;

        match (self.serial(), self.device_serial(session)) {
            (Some(typed), Some(known)) if typed != known => {
                Err((texts().other_certificate)(&format_serial(&typed), &format_serial(&known)))
            }
            _ => Ok(()),
        }
    }

    /// What such a key looks like.
    fn rule(&self) -> &'static str {
        match self.key {
            EditableKey::DeviceFdsk(_) => texts().certificate_rule,
            EditableKey::Certificate(_) => texts().certificate_label_rule,
            EditableKey::AccessKey(_) => texts().access_key_rule,
            EditableKey::AuthenticationCode(_) | EditableKey::IpPassword { .. } => texts().password_rule,
            EditableKey::DeviceToolKey(_) | EditableKey::GroupKey { .. } | EditableKey::BackboneKey => texts().key_rule,
        }
    }

    /// What to know before this one takes the place of another.
    fn warning(&self) -> Option<&'static str> {
        let warning = match self.key {
            EditableKey::AccessKey(_) => texts().replaces_access_key,
            EditableKey::DeviceToolKey(_) => texts().replaces_tool_key,
            EditableKey::GroupKey { .. } => texts().replaces_group_key,
            EditableKey::BackboneKey => texts().replaces_backbone_key,
            EditableKey::AuthenticationCode(_) | EditableKey::IpPassword { .. } => texts().replaces_password,
            EditableKey::DeviceFdsk(_) | EditableKey::Certificate(_) => texts().replaces_certificate,
        };

        self.replaces.then_some(warning)
    }

    /// Returns whether to store it, once that is decided.
    pub fn show(&mut self, ui: &Ui, session: &Session) -> Option<bool> {
        let palette = Palette::from_ui(ui);
        let checked = self.check(session);
        let is_valid = checked.is_ok();

        let title = self.title.clone();
        let heading = Heading { id: "key", icon: icons::KEY, title: &title, width: dialog::WIDTH };
        let store = if self.replaces { texts().replace } else { texts().apply };
        let choices = [Choice { text: store, answer: true, is_enabled: is_valid }];

        let answer = dialog::show(ui, &heading, &choices, false, |ui| {
            let problem = checked.err().filter(|_| !self.text.trim().is_empty());
            let label = keys_of(session, &self.item).into_iter().find(|row| row.key == self.key).map(|row| row.label);
            let rule = self.rule();
            let input = field(ui, &label.unwrap_or_default(), &mut self.text, rule, problem.as_deref());

            if std::mem::take(&mut self.wants_focus) {
                input.request_focus();
            }

            if is_only_for_tools(&self.key) && ui.button(format!("{}  {}", icons::KEY, texts().generate)).clicked() {
                match random_key() {
                    Ok(key) => self.text = key.iter().map(|octet| format!("{octet:02X}")).collect(),
                    Err(error) => self.problem = Some(error.to_string()),
                }
            }

            if is_valid && let Some(serial) = self.serial() {
                ui.label(format!("{}: {}", texts().serial_number, format_serial(&serial)));

                if self.device_serial(session).is_none() {
                    ui.label(texts().takes_serial);
                }
            }
            if let Some(warning) = self.warning() {
                ui.add_space(6.0);
                ui.label(RichText::new(warning).color(palette.warning));
            }
            if let Some(problem) = &self.problem {
                ui.colored_label(palette.error, problem);
            }
        });

        answer.or((is_valid && dialog::is_entered(ui)).then_some(true))
    }

    /// Store what is typed, and return whether that worked. If not, the dialog
    /// says why.
    pub fn store(&mut self, session: &mut Session) -> bool {
        let (editor, text) = (session.editor_mut(), self.text.trim());
        let stored =
            if self.replaces { editor.replace_key(&self.key, text) } else { editor.persist_key(&self.key, text) };

        self.problem = stored.err().map(|error| error_message(&error));
        self.problem.is_none()
    }

    /// The key, if it takes the place of another.
    pub fn replaced_key(&self) -> Option<&EditableKey> {
        self.replaces.then_some(&self.key)
    }

    /// The device that gets its serial number from the certificate, and that
    /// number, where the project does not know it yet.
    pub fn new_serial(&self, session: &Session) -> Option<(Item, String)> {
        let EditableKey::DeviceFdsk(device) = &self.key else { return None };
        let serial = self.serial().filter(|_| self.device_serial(session).is_none())?;

        Some((Item::Device(device.clone()), format_serial(&serial)))
    }
}

/// The question before a key is taken away.
pub fn removal_question(session: &Session, item: &Item, key: &EditableKey) -> Option<Question> {
    let row = keys_of(session, item).into_iter().find(|row| row.key == *key)?;
    let text = match key {
        EditableKey::AccessKey(_) => texts().removes_access_key,
        _ => texts().removes_certificate,
    };

    Some(Question {
        title: (texts().delete_named)(&format!("{} ({})", row.label, label_of(session, item).1)),
        reasons: vec![Reason { text: text.to_owned(), list: Vec::new() }],
        yes: texts().delete,
    })
}

// ================================================================================
// Keyring files
// ================================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyringUse {
    Import,
    Export,
}

/// The dialog for the password of a keyring file, whatever it is for.
pub struct KeyringPassword {
    file: PathBuf,
    password: String,
    problem: Option<String>,
    wants_focus: bool,
}

impl KeyringPassword {
    pub fn new(file: PathBuf) -> Self {
        Self { file, password: String::new(), problem: None, wants_focus: true }
    }

    /// Ask for the password of a file that is there already. Returns whether to
    /// go on, once that is decided.
    pub fn show(&mut self, ui: &Ui, title: &'static str, icon: &'static str, go_on: &'static str) -> Option<bool> {
        self.show_with(ui, title, icon, go_on, |password| !password.is_empty(), None)
    }

    fn show_with(
        &mut self,
        ui: &Ui,
        title: &'static str,
        icon: &'static str,
        go_on: &'static str,
        is_valid: impl Fn(&str) -> bool,
        help: Option<&str>,
    ) -> Option<bool> {
        let palette = Palette::from_ui(ui);
        let is_valid = is_valid(&self.password);
        let problem = (!is_valid && !self.password.is_empty()).then_some(texts().password_rule);

        let heading = Heading { id: "keyring", icon, title, width: dialog::WIDTH };
        let choices = [Choice { text: go_on, answer: true, is_enabled: is_valid }];
        let answer = dialog::show(ui, &heading, &choices, false, |ui| {
            ui.label(self.file.display().to_string());
            ui.add_space(6.0);

            let input = field(ui, texts().password, &mut self.password, "", problem);
            if std::mem::take(&mut self.wants_focus) {
                input.request_focus();
            }
            if let Some(help) = help {
                ui.label(help);
            }
            if let Some(problem) = &self.problem {
                ui.colored_label(palette.error, problem);
            }
        });

        answer.or((is_valid && dialog::is_entered(ui)).then_some(true))
    }

    /// Do something with the file and its password. If it does not work, the
    /// dialog says why.
    pub fn apply<T>(&mut self, act: impl FnOnce(&Path, &str) -> zweidraehte_editor::Result<T>) -> Option<T> {
        act(&self.file, &self.password).map_err(|error| self.problem = Some(error_message(&error))).ok()
    }

    pub fn file(&self) -> &Path {
        &self.file
    }
}

/// The dialog to import the keys of a project, or to export them.
pub struct KeyringForm {
    entered: KeyringPassword,
    does: KeyringUse,
}

impl KeyringForm {
    pub fn new(file: PathBuf, does: KeyringUse) -> Self {
        Self { entered: KeyringPassword::new(file), does }
    }

    /// Returns whether to go on, once that is decided.
    pub fn show(&mut self, ui: &Ui) -> Option<bool> {
        match self.does {
            KeyringUse::Import => self.entered.show(ui, texts().import_keyring, icons::IMPORT, texts().import),
            // Another tool may be more generous with the passwords it takes. One
            // that is chosen here should work everywhere.
            KeyringUse::Export => self.entered.show_with(
                ui,
                texts().export_keyring,
                icons::EXPORT,
                texts().export,
                |password| parse_password(password).is_ok(),
                Some(texts().export_help),
            ),
        }
    }

    /// Import or export, and return what to tell of it. If it did not work, the
    /// dialog says why.
    pub fn apply(&mut self, session: &mut Session) -> Option<String> {
        match self.does {
            KeyringUse::Import => {
                let summary =
                    self.entered.apply(|file, password| session.editor_mut().import_keyring(file, password))?;

                Some(describe_import(session, &summary))
            }
            KeyringUse::Export => {
                self.entered.apply(|file, password| session.editor().export_keyring(file, password))?;

                Some((texts().exported_to)(&self.entered.file().display().to_string()))
            }
        }
    }
}

fn describe_import(session: &Session, summary: &KeyringImportSummary) -> String {
    let project = session.editor().project();
    let mut said = (texts().imported_keys)(summary.matched_devices, summary.matched_groups);

    if summary.ignored_devices + summary.ignored_groups > 0 {
        said = format!("{said}\n{}", (texts().ignored_keys)(summary.ignored_devices, summary.ignored_groups));
    }

    let names = summary.uncertified_devices.iter().filter_map(|id| project.devices.get(id));
    let names: Vec<_> = names.map(|device| name_or(&device.labels, device.id.as_str())).collect();
    if !names.is_empty() {
        said = format!("{said}\n{}", (texts().without_certificate)(&names.join(", ")));
    }

    said
}
