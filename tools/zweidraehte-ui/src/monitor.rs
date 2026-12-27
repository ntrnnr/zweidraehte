//! The window that shows the traffic an interface sees.
//!
//! ```text
//! +--------------------------------------------------+
//! | interface | Telegrams  Bus monitor | Start Clear |
//! +--------------------------------------------------+
//! | list of telegrams                                |
//! +------------------------------+-------------------+
//! | fields of the selected one   | its octets        |
//! +------------------------------+-------------------+
//! ```
//!
//! It needs no project, and draws itself also while the main window is hidden.
//!
//! TODO: Keys from a project or a keyring; a filter; and copying a telegram.

mod fields;
mod list;
mod names;

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use eframe::egui::{
    Align, Button, CentralPanel, Color32, Context, Frame, Label, Layout, Panel, RichText, Ui, ViewportBuilder,
    ViewportCommand, ViewportId,
};
use zweidraehte_client::connector::{BusMedium, FoundInterface, InterfaceAccess};
use zweidraehte_client::{BusError, CaptureMode, SecureCredentials};
use zweidraehte_dissect::{Dissection, Dissector, Medium, Values};
use zweidraehte_editor::monitor::{Capture, CaptureState, Event, Frame as Telegram, Recording, capture_target};
use zweidraehte_editor::{Session, error_message};

use crate::connection::{CredentialForm, Interfaces, takes_secure_tunnels};
use crate::icons;
use crate::language::texts;
use crate::logo::window_icon;
use crate::theme::Palette;
use fields::Fields;
use list::List;
use names::Names;

/// How long an interface in bus monitor mode may deliver nothing before the
/// window says so, as it looks as if nothing worked.
const SILENCE_LIMIT: Duration = Duration::from_secs(10);

/// The monitor and the window it is in.
///
/// It is shared with the function that draws the window, which is called
/// whenever that one has something to draw, and not only with the main window.
#[derive(Default)]
pub struct MonitorWindow {
    monitor: Arc<Mutex<Monitor>>,
}

#[derive(Default)]
struct Monitor {
    is_open: bool,
    /// Whether to look for interfaces. Not in a test, which asks no network.
    may_search: bool,
    interfaces: Interfaces,

    interface: Option<FoundInterface>,
    mode: Option<CaptureMode>,
    credentials: Option<SecureCredentials>,
    credential_form: Option<CredentialForm>,

    names: Names,
    capture: Capture,
    list: List,
    /// The number of the telegram whose fields are shown. It stays when the
    /// recording has dropped it.
    fields: Option<(u64, Fields)>,
    /// How the fields look, over all telegrams.
    layout: fields::FieldLayout,
}

impl MonitorWindow {
    fn id() -> ViewportId {
        ViewportId::from_hash_of("monitor")
    }

    fn lock(&self) -> MutexGuard<'_, Monitor> {
        self.monitor.lock().expect("one thread draws all windows")
    }

    /// Look for interfaces as soon as the window is open.
    pub fn may_search(&mut self) {
        self.lock().may_search = true;
    }

    /// Forget everything, and wait until the interface is given back.
    ///
    /// Dropping the window would not do: egui keeps the function that draws it,
    /// which has a share of the monitor.
    pub fn end(&mut self) {
        *self.lock() = Monitor::default();
    }

    pub fn is_open(&self) -> bool {
        self.lock().is_open
    }

    /// Open the window, or bring it to the front.
    pub fn open(&mut self, context: &Context) {
        if std::mem::replace(&mut self.lock().is_open, true) {
            context.send_viewport_cmd_to(Self::id(), ViewportCommand::Focus);
        }
    }

    /// Take names and data types from one of the open `projects`, of which
    /// `shown` is the one in the main window. This is called with every frame
    /// of that one.
    pub fn know<'a>(&self, context: &Context, projects: impl Iterator<Item = &'a Session>, shown: Option<&Path>) {
        let mut monitor = self.lock();

        if monitor.names.update(projects, shown) {
            monitor.dissect_again();
            context.request_repaint_of(Self::id());
        }
    }

    /// Keep the window there while it is open. This has to be called with
    /// every frame of the main window.
    pub fn show(&self, context: &Context, colour: Color32) {
        if !self.is_open() {
            return;
        }

        let builder = ViewportBuilder::default()
            .with_app_id("zweidraehte-ui")
            .with_title(texts().monitor)
            .with_icon(window_icon(colour))
            .with_inner_size([1100.0, 760.0])
            .with_min_inner_size([720.0, 420.0]);
        let monitor = self.monitor.clone();

        context.show_viewport_deferred(Self::id(), builder, move |ui, _| {
            let mut monitor = monitor.lock().expect("one thread draws all windows");
            monitor.show(ui);

            if ui.input(|input| input.viewport().close_requested()) {
                monitor.close();
                // Only the main window can take this one away.
                ui.ctx().request_repaint_of(ViewportId::ROOT);
            }
        });
    }

    /// Have found `interfaces`, as if by a search.
    #[cfg(test)]
    pub fn take(&self, interfaces: Vec<FoundInterface>) {
        self.lock().interfaces.take(interfaces);
    }

    /// Record `events`, as if an interface had delivered them.
    #[cfg(test)]
    pub fn record(&self, events: impl IntoIterator<Item = Event>) {
        let monitor = self.lock();
        events.into_iter().for_each(|event| monitor.capture.record(event));
    }

    #[cfg(test)]
    pub fn limit(&self, limit: usize) {
        self.lock().capture = Capture::with_limit(limit);
    }
}

impl Monitor {
    /// Give the interface back and search no longer. What was recorded is
    /// there again when the window is opened the next time.
    fn close(&mut self) {
        self.is_open = false;
        self.capture.stop();
        self.interfaces = Interfaces::default();
        self.credential_form = None;
    }

    /// Show the fields of the selected telegram as they are called now.
    fn dissect_again(&mut self) {
        let Some((number, _)) = self.fields else { return };

        // One that the recording has dropped stays as it was.
        if let Some(fields) = self.fields_of(number) {
            self.fields = Some((number, fields));
        }
    }

    /// The fields of entry `number`. `None` if it is no telegram, or gone.
    fn fields_of(&self, number: u64) -> Option<Fields> {
        let recording = self.capture.recording();
        let index = usize::try_from(number.checked_sub(recording.dropped())?).ok()?;

        match &recording.get(index)?.event {
            Event::Frame(telegram) => Some(Fields::new(self.names.dissect(telegram))),
            _ => None,
        }
    }

    fn mode(&self) -> CaptureMode {
        self.mode.unwrap_or(CaptureMode::Telegrams)
    }

    fn start(&mut self, context: &Context) {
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

        let (context, window) = (context.clone(), context.viewport_id());
        self.capture.start(target, self.mode(), move || context.request_repaint_of(window));
    }

    // ================================================================================
    // Drawing
    // ================================================================================

    fn show(&mut self, ui: &mut Ui) {
        if self.may_search {
            self.interfaces.start(ui.ctx());
        }
        self.interfaces.poll();
        self.capture.poll();
        self.show_credential_form(ui);

        let palette = Palette::from_ui(ui);
        let bar = Frame::new().fill(palette.panel).inner_margin(8);
        Panel::top("monitor bar").frame(bar).show(ui, |ui| self.show_bar(ui));
        self.show_notice(ui);

        let details = Frame::new().fill(palette.surface);
        Panel::bottom("telegram").resizable(true).default_size(300.0).min_size(120.0).frame(details).show(ui, |ui| {
            match &mut self.fields {
                Some((_, fields)) => fields.show(ui, &mut self.layout, &self.names),
                None => {
                    ui.centered_and_justified(|ui| ui.weak(texts().monitor_select));
                }
            }
        });

        CentralPanel::default().frame(details).show(ui, |ui| {
            let Some(number) = self.list.show(ui, self.capture.recording(), &self.names) else { return };

            self.fields = self.fields_of(number).map(|fields| (number, fields));
        });
    }

    fn show_credential_form(&mut self, ui: &Ui) {
        let Some(mut form) = self.credential_form.take() else { return };

        match form.show(ui) {
            Some(true) => {
                self.credentials = form.entered.check().ok();
                self.start(ui.ctx());
            }
            Some(false) => {}
            None => self.credential_form = Some(form),
        }
    }

    fn show_bar(&mut self, ui: &mut Ui) {
        let palette = Palette::from_ui(ui);
        let state = self.capture.state();

        ui.horizontal(|ui| {
            // What is listened to does not change under the recording.
            ui.add_enabled_ui(!state.is_running(), |ui| {
                if let Some(chosen) = self.interfaces.show_monitor_menu(ui, self.interface.as_ref()) {
                    self.interface = Some(chosen);
                    self.credentials = None;
                }
                ui.separator();

                for (mode, name, help) in [
                    (CaptureMode::Telegrams, texts().monitor_telegrams, texts().monitor_telegrams_help),
                    (CaptureMode::BusMonitor, texts().monitor_bus, texts().monitor_bus_help),
                ] {
                    if ui.radio(self.mode() == mode, name).on_hover_text(help).clicked() {
                        self.mode = Some(mode);
                    }
                }
            });
            ui.separator();

            if state.is_running() {
                let stop = Button::new(format!("{} {}", icons::STOP, texts().monitor_stop));
                if ui.add_enabled(!matches!(state, CaptureState::Stopping), stop).clicked() {
                    self.capture.stop();
                }
            } else {
                let start = Button::new(format!("{} {}", icons::RUNNING, texts().monitor_start));
                let start = ui.add_enabled(self.interface.is_some(), start);
                if start.on_disabled_hover_text(texts().choose_monitor_interface).clicked() {
                    self.start(ui.ctx());
                }
            }

            let clear = Button::new(format!("{} {}", icons::DELETE, texts().monitor_clear));
            if ui.add_enabled(!self.capture.recording().is_empty(), clear).clicked() {
                self.capture.clear();
                self.list = List::default();
                self.fields = None;
            }

            self.names.show_menu(ui);

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let state = match state {
                    CaptureState::Connecting => texts().monitor_connecting,
                    CaptureState::Receiving => texts().monitor_receiving,
                    CaptureState::Reconnecting(_) => texts().monitor_reconnecting,
                    CaptureState::Stopping => texts().monitor_stopping,
                    _ => texts().monitor_stopped,
                };
                let recording = self.capture.recording();
                let count = (texts().monitor_count)(recording.len(), recording.dropped());

                ui.add(Label::new(RichText::new(format!("{state} · {count}")).color(palette.text_weak)).truncate());
            });
        });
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

/// How long the interface has been connected at `now` without delivering
/// anything. `None` if it has, or if it is not connected.
fn silence(recording: &Recording, now: SystemTime) -> Option<Duration> {
    let last = recording.get(recording.len().checked_sub(1)?)?;

    // A clock that was set back starts the wait anew.
    matches!(last.event, Event::Connected(_)).then(|| now.duration_since(last.time).unwrap_or_default())
}

/// Whether the interface also routes, which rules out bus monitor mode
/// (03/08/04 §2.2.4).
fn is_router(found: &FoundInterface) -> bool {
    matches!(found.access, InterfaceAccess::Ip { routing: Some(_), .. })
}

fn dissect(telegram: &Telegram, values: &impl Values) -> Dissection {
    let medium = match telegram.medium {
        Some(BusMedium::Tp1) => Medium::Tp1,
        Some(BusMedium::Pl110) => Medium::Pl110,
        Some(BusMedium::Rf) => Medium::Rf,
        Some(BusMedium::Ip) => Medium::Ip,
        _ => Medium::Unknown,
    };

    Dissector::default().with_values(values).dissect_cemi(&telegram.octets, medium)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zweidraehte_editor::monitor::Source;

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
        capture.record(Event::Frame(Telegram::new([0x2B, 0x03, 0x03, 0x01, 0x00, 0xCC], Some(BusMedium::Tp1))));
        assert_eq!(silence(&mut capture), None);

        // Another connection has to prove itself again.
        capture.record(connected());
        assert_eq!(silence(&mut capture), Some(Duration::from_secs(12)));
    }
}
