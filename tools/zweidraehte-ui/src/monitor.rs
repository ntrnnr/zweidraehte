//! The traffic an interface sees.
//!
//! ```text
//! +--------------------------------------------------+
//! | interface | Telegrams  Bus monitor | Start        |
//! | names | keys                                      |
//! +--------------------------------------------------+
//! | Clear | Send | File | filter                      |
//! +--------------------------------------------------+
//! | list of telegrams                                |
//! +------------------------------+-------------------+
//! | fields of the selected one   | its octets        |
//! +------------------------------+-------------------+
//! | to | service | value | Send                      |
//! +--------------------------------------------------+
//! ```
//!
//! It has a tab of its own, which needs no project, and is one of the views
//! that a pane of a project can show. In its tab it has panes as well, and in
//! the expert mode one of them can look into a device.
//!
//! TODO: A tab that can be dragged out into a window.

mod columns;
mod composer;
mod device;
mod fields;
mod files;
mod filter;
mod keyring;
mod keys;
mod last_values;
mod list;
mod names;
mod panes;
mod protection;
mod search;
mod sending;
mod suggestions;
mod synchronization;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use eframe::egui::{
    Align, Button, CentralPanel, Context, Frame, Label, Layout, Margin, Panel, RadioButton, RichText, Ui, ViewportId,
    vec2,
};
use serde::{Deserialize, Serialize};
use zweidraehte_client::connector::{FoundInterface, InterfaceAccess};
use zweidraehte_client::{BusError, CaptureMode, GroupAddress, IndividualAddress, SecureCredentials};
use zweidraehte_editor::monitor::{
    Capture, CaptureState, Event, GroupCommand, GroupRequest, Openings, OwnTraffic, Recording, SendRefusal,
    SendRequest, Sending, can_send, capture_target,
};
use zweidraehte_editor::{Session, error_message};

use crate::connection::{CredentialForm, Interfaces, name_of, takes_secure_tunnels};
use crate::dialog::{self, Choice, Heading};
use crate::icons::{self, Icon};
use crate::language::texts;
use crate::navigation::Item;
use crate::secrets::KeyringUse;
use crate::settings::expert_mode;
use crate::theme::Palette;
use crate::workspace::Message;
use composer::{Composer, Kind};
use device::{DevicePage, Wanted};
use fields::Fields;
use files::MonitorFiles;
use filter::Filter;
use keyring::{KeyringAction, KeyringPage};
use keys::MonitorKeys;
use last_values::LastValues;
use list::{Line, List, ListAction, entry_of};
use names::Names;
pub use panes::MonitorPanes;
use protection::Protection;
use sending::{SendForm, ValueEntry};
use suggestions::Known;

/// Enough for the state and six digits in each count.
const STATE_WIDTH: f32 = 440.0;

/// How long an interface in bus monitor mode may deliver nothing before the
/// monitor says so, as it looks as if nothing worked.
const SILENCE_LIMIT: Duration = Duration::from_secs(10);

/// How often to look what was recorded while no monitor is in sight.
const HIDDEN_POLL: Duration = Duration::from_secs(1);

/// How long opening telegrams may hold up a frame of the window. Only a long
/// recording that is gone through again takes several.
const OPENING_LIMIT: Duration = Duration::from_millis(5);

const LEAST_FIELDS: f32 = 60.0;
/// The header of the list and a few telegrams.
const ROOM_FOR_LIST: f32 = 110.0;

/// The one recording there is, and what is recorded.
///
/// It goes on until it is stopped, whatever the window shows. An interface can
/// only be listened to once, so every [`MonitorView`] shows the same.
#[derive(Default)]
pub struct Monitor {
    interface: Option<FoundInterface>,
    mode: Option<CaptureMode>,
    credentials: Option<SecureCredentials>,
    credential_form: Option<CredentialForm>,

    names: Names,
    keys: MonitorKeys,
    files: MonitorFiles,
    capture: Capture,
    waits: Option<Wait>,
    /// Whether an operation runs that may use the interface.
    is_interface_needed: bool,
    /// The user wants to start although it is, and is asked about that.
    asks_to_wait: bool,
    openings: Openings,
    last_values: LastValues,

    /// The bar for sending, and whether it is shown.
    send_form: SendForm,
    /// What the bar has in the expert mode for all other telegrams.
    composer: Composer,
    shows_send_form: bool,
    /// Looks into a device in the expert mode, and whether a pane shows it.
    device: DevicePage,
    shows_device: bool,
    /// The same for the keys that are known.
    keyring: KeyringPage,
    shows_keyring: bool,
    /// The page for the device leads there.
    wants_keyring: bool,
    /// Only the project can do this.
    keyring_use: Option<KeyringUse>,
    /// The devices that something was written to from that page, until
    /// [`take_changed`](Self::take_changed).
    changed: Vec<IndividualAddress>,
    /// The page was asked for from a project.
    is_wanted: bool,
    /// The dialog for a group address of a project.
    access: Option<GroupAccess>,
    /// What is sent once the interface is connected, which was started for it.
    pending: Option<SendRequest>,
    outcome: Outcome,

    /// Whether every telegram was tried with the keys there are now, and its
    /// value noted.
    is_done: bool,
    /// How often the recording was cleared, for the views to notice.
    clears: u64,

    /// Whether a view was drawn since the last poll.
    was_drawn: bool,
    /// The same for the thread, which draws the window anew at once only if
    /// that shows something.
    is_in_sight: Arc<AtomicBool>,
}

/// What the monitor shows beside the telegrams, in panes of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Page {
    Device,
    Keyring,
}

impl Page {
    pub const ALL: [Self; 2] = [Self::Device, Self::Keyring];

    pub fn look(self) -> (Icon, &'static str) {
        match self {
            Self::Device => (icons::DEVICE, texts().inspect),
            Self::Keyring => (icons::KEYRING, texts().keyring_pane),
        }
    }

    /// Whether to offer it. A write to a device is not for everybody.
    pub fn is_offered(self) -> bool {
        self != Self::Device || expert_mode()
    }
}

/// Reading and writing one group address.
struct GroupAccess {
    group: GroupAddress,
    value: ValueEntry,
}

/// What is said of the last telegram that was sent.
#[derive(Default)]
enum Outcome {
    /// Nothing, as nothing was sent from the form that is shown.
    #[default]
    Unsaid,
    /// The connection knows it.
    AsSent,
    /// It never got that far.
    Refused(String),
}

/// What the user wants in the dialog for a group address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AccessAnswer {
    Write,
    Read,
    Close,
}

/// What happens once no operation runs any more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wait {
    /// It was stopped for one, and goes on.
    ToGoOn,
    /// It was not started because of one.
    ToStart,
}

/// What to do about an operation that runs when the monitor is to start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StartAnswer {
    Afterwards,
    /// The operation uses another interface, as the user knows.
    Now,
    Cancel,
}

/// A place that shows the recording: the tab of the monitor, or a pane of a
/// project. Each has a selected telegram and a scroll position of its own.
#[derive(Default)]
pub struct MonitorView {
    list: List,
    filter: Filter,
    /// Whether the filter has looked at every telegram.
    is_filtered: bool,
    shown: Option<Shown>,
    /// How the fields look, over all telegrams.
    layout: fields::FieldLayout,
    /// What of the monitor this was drawn with.
    clears: u64,
    names_revision: u64,
}

/// The telegram whose fields are shown. It stays when the recording has dropped
/// it.
struct Shown {
    number: u64,
    fields: Fields,
    /// The revision of the keys that it was tried with, if it had its turn.
    keys_revision: Option<u64>,
}

impl Monitor {
    /// Take what was recorded. This is called with every frame of the window.
    pub fn poll(&mut self) {
        if self.capture.poll() {
            self.device.take(self.capture.inspection());
        }
        if let Some(wanted) = self.device.go_on() {
            self.ask_device(wanted);
        }
        self.keyring.poll();
        if self.files.take(&mut self.capture) {
            self.start_anew();
        }
        self.follow_pending();

        let was_drawn = std::mem::take(&mut self.was_drawn);
        self.is_in_sight.store(was_drawn, Ordering::Relaxed);
    }

    /// Take names, data types and keys from one of the open `projects`. The one
    /// that is `in_front` gives its own to the monitor in it.
    pub fn know<'a>(&mut self, projects: impl Iterator<Item = &'a Session>, in_front: Option<&Path>) {
        let project = self.names.update(projects, in_front);
        self.capture.set_project(project.map(|session| session.editor().path()));

        if self.shows_device {
            self.device.know(project.and_then(Session::masks));
        }
        if self.shows_keyring {
            self.keyring.know(project);
        }

        // Without telegrams to open or to send there is no reason to read any
        // keys.
        let is_needed = self.shows_send_form || self.shows_device || self.shows_keyring || self.access.is_some();
        if self.capture.recording().is_empty() && !is_needed {
            return;
        }
        if self.keys.update(project) {
            self.openings.restart();
            self.last_values.restart();
            self.device.know_secured(self.keys.ring().secured_devices());
        }

        let recording = self.capture.recording();
        let is_opened = self.openings.follow(recording, self.keys.ring(), OPENING_LIMIT);
        let has_values = self.last_values.follow(recording, &self.openings, OPENING_LIMIT);
        self.is_done = is_opened && has_values;
    }

    /// Where the operations of a project record what they send and receive.
    pub fn own_traffic(&self) -> OwnTraffic {
        self.capture.own_traffic()
    }

    /// The project that the names are from.
    pub fn project(&self) -> Option<&Path> {
        self.names.source()
    }

    #[cfg(test)]
    pub fn add_keyring(&mut self, file: &Path) {
        self.keys.ask_for_password(file.to_owned());
    }

    #[cfg(test)]
    pub fn save_keys(&mut self, file: &Path) {
        let protection = Protection { names: &self.names, keys: self.keys.ring() };

        self.keyring.save_list(protection, file);
    }

    #[cfg(test)]
    pub fn open(&mut self, file: &Path) {
        if self.files.open(&mut self.capture, file) {
            self.start_anew();
        }
    }

    #[cfg(test)]
    pub fn save(&mut self, file: &Path, format: zweidraehte_editor::monitor::CaptureFormat) {
        self.files.save(self.capture.recording(), file.to_owned(), format);
    }

    /// Save only what `view` shows.
    #[cfg(test)]
    pub fn save_shown(&mut self, view: &MonitorView, file: &Path, format: zweidraehte_editor::monitor::CaptureFormat) {
        let shown = view.filter.rows(self.capture.recording()).to_recording();
        self.files.save(&shown, file.to_owned(), format);
    }

    /// What was last sent to `group`, in the terms of the project that is in
    /// front.
    pub fn last_value(&self, group: GroupAddress) -> Option<String> {
        self.last_values.get(group).map(|value| self.names.value(group, value))
    }

    /// Differs whenever a [`last_value`](Self::last_value) may.
    pub fn values_revision(&self) -> (u64, u64) {
        (self.last_values.revision(), self.names.revision())
    }

    pub fn is_running(&self) -> bool {
        self.capture.state().is_running()
    }

    /// Record `events`, as if an interface had delivered them.
    #[cfg(test)]
    pub fn record(&self, events: impl IntoIterator<Item = Event>) {
        events.into_iter().for_each(|event| self.capture.record(event));
    }

    /// Look as if `interface` was listened to in `mode`.
    #[cfg(test)]
    pub fn listen_to(&mut self, interface: FoundInterface, mode: CaptureMode) {
        self.choose(interface, mode);
        self.start(&Context::default());
    }

    /// Choose `interface`, which nothing is opened of once it is started.
    #[cfg(test)]
    pub fn choose(&mut self, interface: FoundInterface, mode: CaptureMode) {
        self.capture.stand_in();
        self.interface = Some(interface);
        self.mode = Some(mode);
    }

    /// Open no interface, whichever is chosen.
    #[cfg(test)]
    pub fn open_nothing(&mut self) {
        self.capture.stand_in();
    }

    #[cfg(test)]
    pub fn limit(&mut self, limit: usize) {
        self.capture = Capture::with_limit(limit);
    }

    /// The fields of entry `number`. `None` if it is no telegram, or gone.
    fn fields_of(&self, number: u64) -> Option<Shown> {
        match &entry_of(self.capture.recording(), number)?.event {
            Event::Frame(telegram) => Some(Shown {
                number,
                fields: Fields::new(self.names.dissect(telegram, self.openings.get(number))),
                keys_revision: self.keys_revision_of(number),
            }),
            _ => None,
        }
    }

    fn keys_revision_of(&self, number: u64) -> Option<u64> {
        self.openings.has_reached(number).then_some(self.keys.revision())
    }

    fn mode(&self) -> CaptureMode {
        self.mode.unwrap_or(CaptureMode::Telegrams)
    }

    // ================================================================================
    // Making room for operations
    // ================================================================================

    /// The interface that nobody else can use meanwhile: a USB interface has
    /// one user, one in bus monitor mode may give no other service (03/08/04
    /// §2.2.4), and a server may have a single tunnel.
    pub fn occupied(&self) -> Option<&FoundInterface> {
        self.interface.as_ref().filter(|found| self.capture.state().is_running() && self.is_alone_with(found))
    }

    /// Whether nobody else can use `interface` while the monitor does.
    fn is_alone_with(&self, interface: &FoundInterface) -> bool {
        let is_usb = matches!(interface.access, InterfaceAccess::Usb { .. });
        let has_one_tunnel = interface.tunnels.is_some_and(|tunnels| tunnels.total == 1);

        is_usb || self.mode() == CaptureMode::BusMonitor || has_one_tunnel
    }

    /// Take note of the operations that run: `may_use` tells whether one of
    /// them may use an interface.
    pub fn follow_operations(&mut self, may_use: impl Fn(&FoundInterface) -> bool) {
        self.is_interface_needed = self.interface.as_ref().is_some_and(may_use);
    }

    /// Give the interface back until [`resume`](Self::resume). One that is
    /// being stopped by the user already does not go on afterwards.
    pub fn pause(&mut self) {
        if self.is_running() && !matches!(self.capture.state(), CaptureState::Stopping) {
            self.capture.stop();
            self.waits = Some(Wait::ToGoOn);
        }
    }

    /// Go on where the monitor was paused, and not where the user stopped it,
    /// or start if that had to wait. This is called while no operation runs.
    pub fn resume(&mut self, context: &Context) {
        if let Some(wait) = self.waits.take() {
            self.listen(context, wait == Wait::ToGoOn);
        }
    }

    /// Start, or ask first if that takes the interface away from an operation.
    fn start(&mut self, context: &Context) {
        if self.is_interface_needed && self.interface.as_ref().is_some_and(|found| self.is_alone_with(found)) {
            self.asks_to_wait = true;
        } else {
            self.listen(context, false);
        }
    }

    /// `is_known` for an interface that was listened to before.
    fn listen(&mut self, context: &Context, is_known: bool) {
        let Some(interface) = &self.interface else { return };

        // Whether credentials are right shows only when they are used.
        if let CaptureState::Failed(error) = self.capture.state()
            && matches!(*error, BusError::SecureSession { .. })
        {
            self.credentials = None;
        }

        let Some(target) = capture_target(interface, self.credentials.as_ref()) else {
            if takes_secure_tunnels(interface) {
                self.credential_form = Some(CredentialForm::new(interface.clone()));
            }
            return;
        };

        let (context, is_in_sight) = (context.clone(), self.is_in_sight.clone());
        let notify = move || {
            // The thread is in no window, so it has to name the one it means.
            if is_in_sight.load(Ordering::Relaxed) {
                context.request_repaint_of(ViewportId::ROOT);
            } else {
                context.request_repaint_after_for(HIDDEN_POLL, ViewportId::ROOT);
            }
        };

        if is_known {
            self.capture.resume(target, self.mode(), notify);
        } else {
            self.capture.start(target, self.mode(), notify);
        }
    }

    // ================================================================================
    // Sending
    // ================================================================================

    /// Ask what to do with `group`. `preferred` is the interface to start with,
    /// if none was chosen for the monitor.
    pub fn access(
        &mut self,
        group: GroupAddress,
        preferred: impl FnOnce() -> Option<(FoundInterface, Option<SecureCredentials>)>,
    ) {
        self.prefer(preferred);

        let mut value = ValueEntry::default();
        value.fill(group, self.last_values.get(group), &self.names);
        self.access = Some(GroupAccess { group, value });
        self.outcome = Outcome::Unsaid;
    }

    /// Show the page for the device at `address`, and listen, as that takes a
    /// connection. `preferred` is as for [`access`](Self::access).
    pub fn look_into(
        &mut self,
        address: IndividualAddress,
        preferred: impl FnOnce() -> Option<(FoundInterface, Option<SecureCredentials>)>,
        context: &Context,
    ) {
        self.prefer(preferred);
        self.shows_device = true;
        self.is_wanted = true;
        self.device.open(address);

        // Without an interface the page says that there is none.
        if !self.is_running() && self.waits.is_none() && self.interface.is_some() {
            self.mode = Some(CaptureMode::Telegrams);
            self.start(context);
        }
    }

    /// The page to go to, once after it was asked for.
    pub fn take_wanted(&mut self) -> Option<Page> {
        if std::mem::take(&mut self.is_wanted) {
            return Some(Page::Device);
        }

        std::mem::take(&mut self.wants_keyring).then_some(Page::Keyring)
    }

    /// What to do with the keys of the project, once after it was asked for.
    pub fn take_keyring_use(&mut self) -> Option<KeyringUse> {
        self.keyring_use.take()
    }

    pub fn tell_of_keyring(&mut self, message: Message) {
        self.keyring.tell(message);
    }

    /// The devices that were written to by hand since the last call. What was
    /// read from them before is not what they hold now.
    ///
    /// TODO: Telegrams that were put together by hand can write to a device as
    /// well.
    pub fn take_changed(&mut self) -> Vec<IndividualAddress> {
        std::mem::take(&mut self.changed)
    }

    /// Take an interface to start with, if none was chosen.
    fn prefer(&mut self, preferred: impl FnOnce() -> Option<(FoundInterface, Option<SecureCredentials>)>) {
        if self.interface.is_none()
            && let Some((interface, credentials)) = preferred()
        {
            self.interface = Some(interface);
            self.credentials = credentials;
        }
    }

    fn protection(&self) -> Protection<'_> {
        Protection { names: &self.names, keys: self.keys.ring() }
    }

    /// Send a value, or ask for one, secured if its group address is.
    fn send_value(&mut self, request: GroupRequest, context: &Context) {
        match self.protection().of_value(request.group) {
            Ok(None) => self.send(request, context),
            Ok(Some(key)) => match request.secured(key) {
                Ok(request) => self.send(request, context),
                Err(error) => self.outcome = Outcome::Refused((texts().send_failed)(&error_message(&error))),
            },
            Err(reason) => self.outcome = Outcome::Refused(reason.to_owned()),
        }
    }

    /// Send `request`. The monitor is started for it if it does not listen yet,
    /// so the answer is seen as well.
    fn send(&mut self, request: impl Into<SendRequest>, context: &Context) {
        let request = request.into();
        self.outcome = Outcome::AsSent;

        match self.capture.state() {
            CaptureState::Connecting if self.mode() == CaptureMode::Telegrams => self.pending = Some(request),
            state if state.is_running() => {
                if let Err(refusal) = self.capture.send(request) {
                    self.refuse(refusal);
                }
            }
            _ if self.waits.is_some() => self.outcome = Outcome::Refused(texts().send_operation_runs.to_owned()),
            _ if self.interface.is_none() => {
                self.outcome = Outcome::Refused(texts().choose_monitor_interface.to_owned());
            }
            _ => {
                self.mode = Some(CaptureMode::Telegrams);
                self.pending = Some(request);
                self.start(context);
            }
        }
    }

    /// Send what the interface was started for once it is there. What does not
    /// come to that is forgotten: a light that goes on later by itself is no
    /// good.
    fn follow_pending(&mut self) {
        let Some(request) = self.pending.take() else { return };

        // A listener that can never send is not worth the wait.
        let target = self.interface.as_ref().and_then(|found| capture_target(found, self.credentials.as_ref()));
        if target.is_some_and(|target| !can_send(&target, self.mode())) {
            self.refuse(SendRefusal::ListensOnly);
            return;
        }

        match self.capture.state() {
            CaptureState::Receiving => {
                if let Err(refusal) = self.capture.send(request) {
                    self.refuse(refusal);
                }
            }
            CaptureState::Connecting => self.pending = Some(request),
            // The user is still asked about the start.
            _ if self.asks_to_wait || self.credential_form.is_some() => self.pending = Some(request),
            _ if self.waits.is_some() => self.outcome = Outcome::Refused(texts().send_operation_runs.to_owned()),
            CaptureState::Failed(error) => {
                self.outcome = Outcome::Refused((texts().monitor_failed)(&error_message(&*error)));
            }
            _ => self.refuse(SendRefusal::NotConnected),
        }
    }

    fn refuse(&mut self, refusal: SendRefusal) {
        self.outcome = Outcome::Refused(refusal_text(refusal, self.mode()).to_owned());
    }

    /// Say what became of the last telegram, in the words of `ui`.
    fn show_outcome(&self, ui: &mut Ui) {
        let palette = Palette::from_ui(ui);

        let (text, colour) = match &self.outcome {
            Outcome::Unsaid => return,
            Outcome::Refused(reason) => (reason.clone(), palette.error),
            Outcome::AsSent if self.pending.is_some() => (texts().monitor_connecting.to_owned(), palette.text_weak),
            Outcome::AsSent => match self.capture.sending() {
                Sending::UnderWay => (texts().send_under_way.to_owned(), palette.text_weak),
                // Whether it was acknowledged is in the list.
                Sending::Done => (texts().send_done.to_owned(), palette.text_weak),
                Sending::Failed(error) => ((texts().send_failed)(&error_message(&*error)), palette.error),
                _ => return,
            },
        };
        ui.add(Label::new(RichText::new(text).color(colour)).wrap());
    }

    /// Whether the interface is in use for something that rules out sending.
    fn is_bus_monitor(&self) -> bool {
        self.mode() == CaptureMode::BusMonitor && self.is_running()
    }

    fn show_send_bar(&mut self, ui: &mut Ui) {
        let mut value: Option<GroupRequest> = None;
        let can_send = !self.is_bus_monitor();
        let is_by_value = !expert_mode() || self.composer.kind() == Kind::GroupValue;

        ui.horizontal_wrapped(|ui| {
            if expert_mode() {
                self.composer.show_picker(ui);
            }
            if is_by_value {
                let protection = Protection { names: &self.names, keys: self.keys.ring() };
                value = self.send_form.show(ui, protection, can_send);
            }

            if can_send {
                self.show_outcome(ui);
            } else {
                self.show_bus_monitor_note(ui);
            }
        });
        if let Some(value) = value {
            self.send_value(value, ui.ctx());
        }
        if !is_by_value {
            let protection = Protection { names: &self.names, keys: self.keys.ring() };

            if let Some(request) = self.composer.show(ui, protection, can_send) {
                self.send(request, ui.ctx());
            }
        }
    }

    /// Which pages there are on screen.
    pub fn set_shown(&mut self, device: bool, keyring: bool, context: &Context) {
        if (device, keyring) != (self.shows_device, self.shows_keyring) {
            (self.shows_device, self.shows_keyring) = (device, keyring);
            // The keys are read for it.
            context.request_repaint();
        }
    }

    /// Draw the tabs of `page`, which are in the head of its pane.
    pub fn show_page_tabs(&mut self, ui: &mut Ui, page: Page) {
        match page {
            Page::Device => self.device.show_tabs(ui),
            Page::Keyring => self.keyring.show_tabs(ui),
        }
    }

    pub fn show_page(&mut self, ui: &mut Ui, page: Page) {
        self.was_drawn = true;
        self.is_in_sight.store(true, Ordering::Relaxed);

        let surface = Palette::from_ui(ui).surface;

        Frame::new().fill(surface).show(ui, |ui| {
            ui.set_min_size(ui.available_size());
            match page {
                Page::Device => self.show_device(ui),
                Page::Keyring => self.show_keyring(ui),
            }
        });
    }

    fn can_ask_devices(&self) -> bool {
        matches!(self.capture.state(), CaptureState::Receiving) && self.mode() == CaptureMode::Telegrams
    }

    fn show_keyring(&mut self, ui: &mut Ui) {
        let is_connected = self.can_ask_devices();
        let protection = Protection { names: &self.names, keys: self.keys.ring() };

        let project = self.names.source();
        let wanted = match self.keyring.show(ui, protection, project, &self.device, is_connected) {
            Some(KeyringAction::Synchronize { devices, accepted }) => self.device.synchronize(devices, accepted),
            Some(KeyringAction::Stop) => Some(self.device.stop()),
            Some(KeyringAction::Exchange(does)) => {
                self.keyring_use = Some(does);
                None
            }
            Some(KeyringAction::OpenFile) => {
                self.keys.pick_file(ui.ctx());
                None
            }
            None => None,
        };
        if let Some(wanted) = wanted {
            self.ask_device(wanted);
            ui.ctx().request_repaint();
        }
    }

    fn show_device(&mut self, ui: &mut Ui) {
        let is_connected = self.can_ask_devices();
        let protection = Protection { names: &self.names, keys: self.keys.ring() };

        if let Some(wanted) = self.device.show(ui, protection, is_connected) {
            self.ask_device(wanted);
        }
    }

    fn ask_device(&mut self, wanted: Wanted) {
        match wanted {
            Wanted::Ask { device, request, known } => {
                // Whether it went well does not matter: a part of it may have
                // been written.
                if request.changes_device() {
                    self.changed.push(device.address);
                }
                if let Err(refusal) = self.capture.inspect(device, request, known) {
                    self.device.refuse(refusal_text(refusal, self.mode()).to_owned());
                }
            }
            Wanted::Search { request, known } => {
                if let Err(refusal) = self.capture.search(request, known) {
                    self.device.refuse(refusal_text(refusal, self.mode()).to_owned());
                }
            }
            Wanted::Stop => self.capture.stop_inspection(),
            Wanted::Keyring => self.wants_keyring = true,
        }
    }

    fn show_bus_monitor_note(&mut self, ui: &mut Ui) {
        ui.add(Label::new(RichText::new(texts().send_in_bus_monitor).color(Palette::from_ui(ui).warning)).wrap());

        if ui.button(texts().monitor_telegrams_instead).clicked() {
            self.mode = Some(CaptureMode::Telegrams);
            self.start(ui.ctx());
        }
    }

    fn show_access(&mut self, ui: &Ui, interfaces: &mut Interfaces) {
        let Some(mut access) = self.access.take() else { return };
        let group = access.group;

        // An answer is to be seen here at once, as in the list.
        self.was_drawn = true;
        self.is_in_sight.store(true, Ordering::Relaxed);

        let title = self.names.group(group);
        let heading = Heading { id: "group access", icon: icons::SEND, title: &title, width: dialog::WIDTH };
        let checked = access.value.check(Some(group), &self.names);
        let key = self.protection().of_value(group);
        let can_send = !self.is_bus_monitor() && key.is_ok();
        let choices = [
            Choice { is_enabled: can_send && checked.is_ok(), ..Choice::new(texts().send_write, AccessAnswer::Write) },
            Choice { is_enabled: can_send, ..Choice::new(texts().send_read, AccessAnswer::Read) },
        ];

        let mut is_entered = false;
        let answer = dialog::show_with(ui, &heading, &choices, (texts().close, AccessAnswer::Close), |ui| {
            let last = self.last_value(group).unwrap_or_else(|| texts().send_no_last_value.to_owned());
            ui.label(format!("{}: {last}", texts().last_value));
            ui.add_space(4.0);

            is_entered = ui.horizontal_wrapped(|ui| access.value.show(ui, Some(group), &self.names)).inner;
            if let Err(problem) = &checked
                && !problem.is_empty()
            {
                ui.colored_label(Palette::from_ui(ui).warning, problem);
            }
            ui.add_space(4.0);

            ui.horizontal(|ui| {
                ui.label(texts().send_through);
                let can_choose = !self.is_running() && self.waits.is_none();
                ui.add_enabled_ui(can_choose, |ui| {
                    if let Some(chosen) = interfaces.show_monitor_menu(ui, self.interface.as_ref()) {
                        self.interface = Some(chosen);
                        self.credentials = None;
                    }
                });
            });

            if let Ok(Some(_)) = key {
                ui.add(Label::new(RichText::new(texts().send_will_be_secured).weak()).wrap());
            }
            if let Err(reason) = key {
                ui.colored_label(Palette::from_ui(ui).warning, reason);
            } else if self.is_bus_monitor() {
                self.show_bus_monitor_note(ui);
            } else if !self.is_running() && self.waits.is_none() {
                ui.weak(texts().send_starts_monitor);
            }
            self.show_outcome(ui);
        });

        let service = match (answer, checked) {
            (Some(AccessAnswer::Close), _) => return,
            (Some(AccessAnswer::Read), _) => Some(GroupCommand::Read),
            (Some(AccessAnswer::Write), Ok(value)) => Some(GroupCommand::Write(value)),
            (None, Ok(value)) if is_entered && can_send => Some(GroupCommand::Write(value)),
            _ => None,
        };

        // It stays open, to see the answer or to send the next one.
        self.access = Some(access);
        if let Some(service) = service {
            self.send_value(GroupRequest { group, service }, ui.ctx());
            ui.ctx().request_repaint();
        }
    }

    // ================================================================================
    // Drawing
    // ================================================================================

    /// Draw the monitor in a pane of a project, with what `view` shows of it.
    /// Returns what to go to in the project that the names are from.
    pub fn show(&mut self, ui: &mut Ui, view: &mut MonitorView, interfaces: &mut Interfaces) -> Option<Item> {
        self.show_connection(ui, interfaces);
        self.show_telegrams(ui, view, false)
    }

    /// Draw what is the same for all panes: the interface, where names and keys
    /// are from, and what went wrong.
    fn show_connection(&mut self, ui: &mut Ui, interfaces: &mut Interfaces) {
        self.was_drawn = true;
        self.is_in_sight.store(true, Ordering::Relaxed);

        let bar = Frame::new().fill(Palette::from_ui(ui).panel).inner_margin(8);
        Panel::top("monitor bar").frame(bar).show(ui, |ui| self.show_bar(ui, interfaces));
        self.files.show_outcome(ui);
        // They are looked at again only when there is something to open.
        if !self.capture.recording().is_empty() {
            self.keys.show_problem(ui);
        }
        self.show_notice(ui);
    }

    /// Draw what a page of a project needs of the connection, where nothing else
    /// on screen has it.
    pub fn show_short_connection(&mut self, ui: &mut Ui, interfaces: &mut Interfaces) {
        let bar = Frame::new().fill(Palette::from_ui(ui).panel).inner_margin(Margin::symmetric(8, 5));

        Panel::top("connection").frame(bar).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                self.show_interface_choice(ui, interfaces);
                // Nobody asks a device through a bus monitor, and the choice of
                // the mode is not here.
                if self.show_start_button(ui) {
                    self.mode = Some(CaptureMode::Telegrams);
                    self.start(ui.ctx());
                }
                // How many telegrams there are does not matter here.
                ui.weak(self.capture_state());
            });
        });
        self.show_notice(ui);
    }

    /// Draw the telegrams, the fields of the selected one, and the bar for
    /// sending. `is_low` if other panes take a part of the height.
    fn show_telegrams(&mut self, ui: &mut Ui, view: &mut MonitorView, is_low: bool) -> Option<Item> {
        let size = ui.available_size();
        let palette = Palette::from_ui(ui);

        let bar = Frame::new().fill(palette.panel).inner_margin(8);
        Panel::top("telegrams bar").frame(bar).show(ui, |ui| self.show_tools(ui, view));
        // Only now, as the filter may be another one, and the recording empty.
        view.follow(self);
        let is_done = self.is_done && view.is_filtered;
        if !is_done && !self.capture.recording().is_empty() {
            ui.ctx().request_repaint();
        }

        if self.shows_send_form {
            Panel::bottom("send").frame(bar).show(ui, |ui| self.show_send_bar(ui));
        }

        // What the user makes of the height is kept apart for a low pane, and
        // never takes all of it from the list.
        let details = Frame::new().fill(palette.surface);
        let name = if is_low { "fields in a low pane" } else { "telegram" };
        let most = (ui.available_height() - ROOM_FOR_LIST).max(LEAST_FIELDS);
        let panel = Panel::bottom(name).default_size((size.y * 0.4).clamp(80.0, 300.0)).size_range(LEAST_FIELDS..=most);
        let panel = panel.resizable(true).frame(details);
        let show_fields = |ui: &mut Ui| match &mut view.shown {
            Some(shown) => shown.fields.show(ui, &mut view.layout, &self.names),
            None => {
                ui.centered_and_justified(|ui| ui.weak(texts().monitor_select));
                None
            }
        };
        let wanted = panel.show(ui, show_fields).inner;
        if let Some(expression) = wanted.or(self.composer.take_wanted()) {
            view.filter.narrow(&expression);
            view.list.restart();
            ui.ctx().request_repaint();
        }

        let action = CentralPanel::default()
            .frame(details)
            .show(ui, |ui| {
                let rows = view.filter.rows(self.capture.recording());

                view.list.show(ui, &rows, &self.openings, &self.names)
            })
            .inner?;

        match action {
            // Also a click for the menu selects. That must not end what was
            // selected or revealed in the same telegram.
            ListAction::Select(number) if view.shown.as_ref().is_some_and(|shown| shown.number == number) => {}
            ListAction::Select(number) => view.shown = self.fields_of(number),
            ListAction::Filter(condition) => {
                view.filter.add(condition);
                view.list.restart();
                ui.ctx().request_repaint();
            }
            ListAction::GoTo(item) => return Some(item),
            ListAction::CopyText(number) => self.copy(ui, view, number, |shown| {
                let entry = entry_of(self.capture.recording(), number);
                let line = entry.map(|entry| {
                    Line::new(entry, self.openings.get(number), &self.names).as_text(entry, &self.names) + "\n\n"
                });

                line.unwrap_or_default() + &shown.as_text(&self.names)
            }),
            ListAction::SendAgain(number) => {
                let dissection = match &entry_of(self.capture.recording(), number)?.event {
                    Event::Frame(telegram) => self.names.dissect(telegram, self.openings.get(number)),
                    _ => return None,
                };
                self.composer.choose(Kind::GroupValue);
                self.send_form.fill(&dissection.summary, &self.names);
                self.outcome = Outcome::Unsaid;
                self.shows_send_form = true;
                ui.ctx().request_repaint();
            }
            ListAction::Edit(number) => {
                let dissection = match &entry_of(self.capture.recording(), number)?.event {
                    Event::Frame(telegram) => self.names.dissect(telegram, self.openings.get(number)),
                    _ => return None,
                };
                if self.composer.fill(&dissection, &self.names) {
                    self.outcome = Outcome::Unsaid;
                    self.shows_send_form = true;
                }
                ui.ctx().request_repaint();
            }
            ListAction::CopyOctets(number) => self.copy(ui, view, number, Fields::as_octets),
        }

        None
    }

    /// Copy what `text` makes of entry `number`. If that is the one whose
    /// fields are shown, its keys are as hidden as they are there.
    fn copy(&self, ui: &Ui, view: &MonitorView, number: u64, text: impl FnOnce(&Fields) -> String) {
        let other = match &view.shown {
            Some(shown) if shown.number == number => None,
            _ => self.fields_of(number),
        };

        if let Some(shown) = other.as_ref().or(view.shown.as_ref()).filter(|shown| shown.number == number) {
            ui.ctx().copy_text(text(&shown.fields));
        }
    }

    /// Whether [`show_dialog`](Self::show_dialog) has something to ask.
    pub fn has_dialog(&self) -> bool {
        self.asks_to_wait || self.credential_form.is_some() || self.keys.has_dialog() || self.access.is_some()
    }

    /// Ask for what it takes to get into the interface, or into a keyring file,
    /// or what to send to a group address. There is one dialog, however many views there are.
    pub fn show_dialog(&mut self, ui: &Ui, interfaces: &mut Interfaces) {
        self.keys.show_dialog(ui);
        if self.keys.has_dialog() {
            return;
        }

        if self.asks_to_wait {
            self.show_start_question(ui);
            return;
        }

        let Some(mut form) = self.credential_form.take() else {
            self.show_access(ui, interfaces);
            return;
        };

        match form.show(ui) {
            Some(true) => {
                self.credentials = form.entered.check().ok();
                // What there is to ask was asked before the form came up.
                self.listen(ui.ctx(), false);
            }
            Some(false) => {}
            None => self.credential_form = Some(form),
        }
    }

    fn show_start_question(&mut self, ui: &Ui) {
        let Some(interface) = &self.interface else {
            self.asks_to_wait = false;
            return;
        };

        let heading = Heading {
            id: "monitor start",
            icon: icons::MONITOR.glyph,
            title: texts().monitor_operation_runs,
            width: dialog::WIDTH,
        };
        let choices = [
            Choice::new(texts().monitor_start_afterwards, StartAnswer::Afterwards),
            Choice::new(texts().monitor_start_now, StartAnswer::Now),
        ];
        let answer = dialog::show(ui, &heading, &choices, StartAnswer::Cancel, |ui| {
            ui.add(Label::new((texts().monitor_may_disturb)(&name_of(interface))).wrap());
        });

        self.asks_to_wait = answer.is_none();
        match answer {
            Some(StartAnswer::Afterwards) => self.waits = Some(Wait::ToStart),
            Some(StartAnswer::Now) => self.listen(ui.ctx(), false),
            Some(StartAnswer::Cancel) | None => {}
        }
    }

    fn show_bar(&mut self, ui: &mut Ui, interfaces: &mut Interfaces) {
        // A narrow pane needs several lines for it.
        ui.horizontal_wrapped(|ui| {
            self.show_interface_choice(ui, interfaces);

            let can_choose = self.can_choose();
            for (mode, name, help) in [
                (CaptureMode::Telegrams, texts().monitor_telegrams, texts().monitor_telegrams_help),
                (CaptureMode::BusMonitor, texts().monitor_bus, texts().monitor_bus_help),
            ] {
                let choice = ui.add_enabled(can_choose, RadioButton::new(self.mode() == mode, name));
                if choice.on_hover_text(help).clicked() {
                    self.mode = Some(mode);
                }
            }

            // This also goes on while an interface is listened to.
            let mut records_own = self.capture.records_own();
            let own = ui.checkbox(&mut records_own, texts().monitor_own);
            if own.on_hover_text(texts().monitor_own_help).changed() {
                self.capture.set_records_own(records_own);
            }

            if self.show_start_button(ui) {
                self.start(ui.ctx());
            }

            self.names.show_menu(ui);
            self.keys.show_menu(ui, self.names.source());
            self.show_capture_state(ui);
        });
    }

    /// What is listened to does not change under the recording.
    fn can_choose(&self) -> bool {
        !self.capture.state().is_running() && self.waits.is_none()
    }

    fn show_interface_choice(&mut self, ui: &mut Ui, interfaces: &mut Interfaces) {
        ui.add_enabled_ui(self.can_choose(), |ui| {
            if let Some(chosen) = interfaces.show_monitor_menu(ui, self.interface.as_ref()) {
                self.interface = Some(chosen);
                self.credentials = None;
            }
        });
    }

    /// The button that starts, or the one that stops while it runs. Returns
    /// whether to start.
    fn show_start_button(&mut self, ui: &mut Ui) -> bool {
        if self.can_choose() {
            let start = Button::new(format!("{} {}", icons::RUNNING, texts().monitor_start));
            let start = ui.add_enabled(self.interface.is_some(), start);

            return start.on_disabled_hover_text(texts().choose_monitor_interface).clicked();
        }

        let is_stopping = matches!(self.capture.state(), CaptureState::Stopping);
        let stop = Button::new(format!("{} {}", icons::STOP, texts().monitor_stop));
        if ui.add_enabled(!is_stopping, stop).clicked() {
            self.capture.stop();
            self.waits = None;
        }

        false
    }

    fn capture_state(&self) -> &'static str {
        match self.capture.state() {
            _ if self.waits == Some(Wait::ToGoOn) => texts().monitor_paused,
            _ if self.waits == Some(Wait::ToStart) => texts().monitor_waits,
            CaptureState::Connecting => texts().monitor_connecting,
            CaptureState::Receiving => texts().monitor_receiving,
            CaptureState::Reconnecting(_) => texts().monitor_reconnecting,
            CaptureState::Stopping => texts().monitor_stopping,
            _ => texts().monitor_stopped,
        }
    }

    fn show_capture_state(&self, ui: &mut Ui) {
        let state = self.capture_state();
        let recording = self.capture.recording();
        let count = (texts().monitor_count)(recording.len(), recording.dropped());
        let text = RichText::new(format!("{state} · {count}")).color(Palette::from_ui(ui).text_weak);

        // It gets longer with the recording. In a place of its own size it is on
        // the same line from the start, and does not move the panes when it no
        // longer fits behind the menus.
        let size = vec2(STATE_WIDTH.min(ui.max_rect().width()), ui.spacing().interact_size.y);
        ui.allocate_ui_with_layout(size, Layout::left_to_right(Align::Center), |ui| {
            ui.set_min_width(size.x);
            ui.add(Label::new(text).truncate());
        });
    }

    /// The bar for the telegrams in a pane.
    fn show_tools(&mut self, ui: &mut Ui, view: &mut MonitorView) {
        ui.horizontal_wrapped(|ui| {
            let clear = Button::new(format!("{} {}", icons::DELETE, texts().monitor_clear));
            if ui.add_enabled(!self.capture.recording().is_empty(), clear).clicked() {
                self.capture.clear();
                self.start_anew();
            }

            let send = Button::new(format!("{} {}", icons::SEND, texts().send)).selected(self.shows_send_form);
            if ui.add(send).on_hover_text(texts().send_help).clicked() {
                self.shows_send_form = !self.shows_send_form;
                self.outcome = Outcome::Unsaid;
            }

            // A file takes the place of what is recorded.
            let can_open = !self.is_running() && self.waits.is_none();
            let rows = view.filter.rows(self.capture.recording());
            self.files.show_menu(ui, can_open, &rows, self.is_done && view.is_filtered);

            let known = Known { recording: self.capture.recording(), openings: &self.openings, names: &self.names };
            if view.filter.show(ui, &known) {
                view.list.restart();
            }
        });
    }

    /// The recording has other entries under the same numbers.
    fn start_anew(&mut self) {
        self.openings.restart();
        self.last_values.clear();
        self.clears += 1;
    }

    /// What is to be known before a start, or about how the last one went.
    fn show_notice(&mut self, ui: &mut Ui) {
        let palette = Palette::from_ui(ui);
        let mode = self.mode();

        let (text, colour, offers_telegrams) = match self.capture.state() {
            // The mode may be another one by now.
            CaptureState::Failed(error)
                if matches!(*error, BusError::BusMonitorRefused) && mode == CaptureMode::BusMonitor =>
            {
                (texts().monitor_bus_refused.to_owned(), palette.error, true)
            }
            CaptureState::Failed(error) if !matches!(*error, BusError::BusMonitorRefused) => {
                ((texts().monitor_failed)(&error_message(&*error)), palette.error, false)
            }
            CaptureState::Reconnecting(error) => {
                ((texts().monitor_retries)(&error_message(&*error)), palette.warning, false)
            }
            // An acknowledgement of anything would be enough to end this.
            CaptureState::Receiving if mode == CaptureMode::BusMonitor => {
                match silence(self.capture.recording(), SystemTime::now()) {
                    Some(silence) if silence >= SILENCE_LIMIT => {
                        (texts().monitor_bus_silent.to_owned(), palette.warning, true)
                    }
                    // Nothing else would draw the window then.
                    Some(silence) => {
                        ui.ctx().request_repaint_after(SILENCE_LIMIT - silence);
                        return;
                    }
                    None => return,
                }
            }
            CaptureState::Stopped if self.waits.is_some() => return,
            // It may try nevertheless: some do more than the standard asks for.
            CaptureState::Stopped
                if mode == CaptureMode::BusMonitor && self.interface.as_ref().is_some_and(is_router) =>
            {
                (texts().monitor_bus_router.to_owned(), palette.warning, false)
            }
            CaptureState::Stopped if mode == CaptureMode::BusMonitor => {
                (texts().monitor_bus_effects.to_owned(), palette.warning, false)
            }
            _ => return,
        };

        let frame = Frame::new().fill(palette.panel).inner_margin(8);
        Panel::top("monitor notice").frame(frame).show(ui, |ui| {
            ui.add(Label::new(RichText::new(text).color(colour)).wrap());

            if offers_telegrams && ui.button(texts().monitor_telegrams_instead).clicked() {
                self.mode = Some(CaptureMode::Telegrams);
                self.start(ui.ctx());
            }
        });
    }
}

impl MonitorView {
    /// Catch up with what happened to `monitor`, maybe in another view.
    fn follow(&mut self, monitor: &Monitor) {
        if std::mem::replace(&mut self.clears, monitor.clears) != monitor.clears {
            self.list = List::default();
            self.shown = None;
        }
        self.is_filtered = self.filter.follow(monitor);

        // The fields as they are called now, and with the keys there are now
        // once it is their turn. Those of a telegram that the recording has
        // dropped stay as they were.
        let revision = monitor.names.revision();
        let is_renamed = std::mem::replace(&mut self.names_revision, revision) != revision;

        let Some(shown) = &self.shown else { return };
        let keys_revision = monitor.keys_revision_of(shown.number);
        let is_opened_anew = keys_revision.is_some() && keys_revision != shown.keys_revision;
        if (is_renamed || is_opened_anew)
            && let Some(fields) = monitor.fields_of(shown.number)
        {
            self.shown = Some(fields);
        }
    }
}

fn refusal_text(refusal: SendRefusal, mode: CaptureMode) -> &'static str {
    match refusal {
        SendRefusal::ListensOnly if mode == CaptureMode::BusMonitor => texts().send_in_bus_monitor,
        SendRefusal::ListensOnly => texts().send_over_routing,
        SendRefusal::Busy => texts().inspect_busy,
        _ => texts().send_not_connected,
    }
}

/// How long the interface has been connected at `now` without delivering
/// anything. `None` if it has, or if it is not connected.
fn silence(recording: &Recording, now: SystemTime) -> Option<Duration> {
    // Our own frames do not come from there.
    let last = recording.iter().rev().find(|entry| !matches!(&entry.event, Event::Frame(frame) if frame.is_own))?;

    // A clock that was set back starts the wait anew.
    matches!(last.event, Event::Connected(_)).then(|| now.duration_since(last.time).unwrap_or_default())
}

/// Whether the interface also routes, which rules out bus monitor mode
/// (03/08/04 §2.2.4).
fn is_router(found: &FoundInterface) -> bool {
    matches!(found.access, InterfaceAccess::Ip { routing: Some(_), .. })
}

#[cfg(test)]
mod tests {
    use super::*;
    use zweidraehte_client::BusMedium;
    use zweidraehte_editor::monitor::{Frame as Telegram, Source};

    #[test]
    fn an_interface_is_silent_until_it_delivers_something() {
        let mut capture = Capture::with_limit(10);
        // Recorded events have this time.
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(12);
        let silence = |capture: &mut Capture| {
            capture.poll();

            silence(capture.recording(), now)
        };
        let connected = || Event::Connected(Source::new("Line", CaptureMode::BusMonitor));

        assert_eq!(silence(&mut capture), None);
        capture.record(connected());
        assert_eq!(silence(&mut capture), Some(Duration::from_secs(12)));
        capture.record(Event::Frame(Telegram::own([0x29, 0x00], None)));
        assert_eq!(silence(&mut capture), Some(Duration::from_secs(12)), "that did not come from there");
        capture.record(Event::Frame(Telegram::new([0x2B, 0x03, 0x03, 0x01, 0x00, 0xCC], Some(BusMedium::Tp1))));
        assert_eq!(silence(&mut capture), None);

        // Another connection has to prove itself again.
        capture.record(connected());
        assert_eq!(silence(&mut capture), Some(Duration::from_secs(12)));
    }
}
