//! The traffic an interface sees.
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
//! It has a tab of its own, which needs no project, and is one of the views
//! that a pane of a project can show.
//!
//! TODO: Keys from a project or a keyring; a filter; and copying a telegram.
//! A tab that can be dragged out into a window.

mod fields;
mod list;
mod names;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use eframe::egui::{Button, CentralPanel, Context, Frame, Label, Panel, RadioButton, RichText, Ui, ViewportId};
use zweidraehte_client::connector::{BusMedium, FoundInterface, InterfaceAccess};
use zweidraehte_client::{BusError, CaptureMode, SecureCredentials};
use zweidraehte_dissect::{Dissection, Dissector, Medium, Values};
use zweidraehte_editor::monitor::{Capture, CaptureState, Event, Frame as Telegram, Recording, capture_target};
use zweidraehte_editor::{Session, error_message};

use crate::connection::{CredentialForm, Interfaces, takes_secure_tunnels};
use crate::icons;
use crate::language::texts;
use crate::theme::Palette;
use fields::Fields;
use list::List;
use names::Names;

/// How long an interface in bus monitor mode may deliver nothing before the
/// monitor says so, as it looks as if nothing worked.
const SILENCE_LIMIT: Duration = Duration::from_secs(10);

/// How often to look what was recorded while no monitor is in sight.
const HIDDEN_POLL: Duration = Duration::from_secs(1);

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
    capture: Capture,
    /// How often the recording was cleared, for the views to notice.
    clears: u64,

    /// Whether a view was drawn since the last poll.
    was_drawn: bool,
    /// The same for the thread, which draws the window anew at once only if
    /// that shows something.
    is_in_sight: Arc<AtomicBool>,
}

/// A place that shows the recording: the tab of the monitor, or a pane of a
/// project. Each has a selected telegram and a scroll position of its own.
#[derive(Default)]
pub struct MonitorView {
    list: List,
    /// The number of the telegram whose fields are shown. It stays when the
    /// recording has dropped it.
    fields: Option<(u64, Fields)>,
    /// How the fields look, over all telegrams.
    layout: fields::FieldLayout,
    /// What of the monitor this was drawn with.
    clears: u64,
    names_revision: u64,
}

impl Monitor {
    /// Take what was recorded. This is called with every frame of the window.
    pub fn poll(&mut self) {
        self.capture.poll();

        let was_drawn = std::mem::take(&mut self.was_drawn);
        self.is_in_sight.store(was_drawn, Ordering::Relaxed);
    }

    /// Take names and data types from one of the open `projects`. The one that
    /// is `in_front` gives its own to the monitor in it.
    pub fn know<'a>(&mut self, projects: impl Iterator<Item = &'a Session>, in_front: Option<&Path>) {
        self.names.update(projects, in_front);
    }

    pub fn is_running(&self) -> bool {
        self.capture.state().is_running()
    }

    /// Record `events`, as if an interface had delivered them.
    #[cfg(test)]
    pub fn record(&self, events: impl IntoIterator<Item = Event>) {
        events.into_iter().for_each(|event| self.capture.record(event));
    }

    #[cfg(test)]
    pub fn limit(&mut self, limit: usize) {
        self.capture = Capture::with_limit(limit);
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

        let (context, is_in_sight) = (context.clone(), self.is_in_sight.clone());
        self.capture.start(target, self.mode(), move || {
            // The thread is in no window, so it has to name the one it means.
            if is_in_sight.load(Ordering::Relaxed) {
                context.request_repaint_of(ViewportId::ROOT);
            } else {
                context.request_repaint_after_for(HIDDEN_POLL, ViewportId::ROOT);
            }
        });
    }

    // ================================================================================
    // Drawing
    // ================================================================================

    /// Draw the monitor with what `view` shows of it.
    pub fn show(&mut self, ui: &mut Ui, view: &mut MonitorView, interfaces: &mut Interfaces) {
        self.was_drawn = true;
        self.is_in_sight.store(true, Ordering::Relaxed);
        let size = ui.available_size();

        let palette = Palette::from_ui(ui);
        let bar = Frame::new().fill(palette.panel).inner_margin(8);
        Panel::top("monitor bar").frame(bar).show(ui, |ui| self.show_bar(ui, interfaces));
        self.show_notice(ui);
        view.follow(self);

        // A pane of a project may be low.
        let details = Frame::new().fill(palette.surface);
        let height = (size.y * 0.4).clamp(80.0, 300.0);
        Panel::bottom("telegram").resizable(true).default_size(height).min_size(60.0).frame(details).show(ui, |ui| {
            match &mut view.fields {
                Some((_, fields)) => fields.show(ui, &mut view.layout, &self.names),
                None => {
                    ui.centered_and_justified(|ui| ui.weak(texts().monitor_select));
                }
            }
        });

        CentralPanel::default().frame(details).show(ui, |ui| {
            let Some(number) = view.list.show(ui, self.capture.recording(), &self.names) else { return };

            view.fields = self.fields_of(number).map(|fields| (number, fields));
        });
    }

    /// Whether [`show_dialog`](Self::show_dialog) has something to ask.
    pub fn has_dialog(&self) -> bool {
        self.credential_form.is_some()
    }

    /// Ask for what it takes to get into the interface. There is one dialog,
    /// however many views there are.
    pub fn show_dialog(&mut self, ui: &Ui) {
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

    fn show_bar(&mut self, ui: &mut Ui, interfaces: &mut Interfaces) {
        let palette = Palette::from_ui(ui);
        let state = self.capture.state();

        // A narrow pane needs several lines for it.
        ui.horizontal_wrapped(|ui| {
            // What is listened to does not change under the recording.
            let can_choose = !state.is_running();
            ui.add_enabled_ui(can_choose, |ui| {
                if let Some(chosen) = interfaces.show_monitor_menu(ui, self.interface.as_ref()) {
                    self.interface = Some(chosen);
                    self.credentials = None;
                }
            });

            for (mode, name, help) in [
                (CaptureMode::Telegrams, texts().monitor_telegrams, texts().monitor_telegrams_help),
                (CaptureMode::BusMonitor, texts().monitor_bus, texts().monitor_bus_help),
            ] {
                let choice = ui.add_enabled(can_choose, RadioButton::new(self.mode() == mode, name));
                if choice.on_hover_text(help).clicked() {
                    self.mode = Some(mode);
                }
            }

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
                self.clears += 1;
            }

            self.names.show_menu(ui);

            let state = match state {
                CaptureState::Connecting => texts().monitor_connecting,
                CaptureState::Receiving => texts().monitor_receiving,
                CaptureState::Reconnecting(_) => texts().monitor_reconnecting,
                CaptureState::Stopping => texts().monitor_stopping,
                _ => texts().monitor_stopped,
            };
            let recording = self.capture.recording();
            let count = (texts().monitor_count)(recording.len(), recording.dropped());
            ui.label(RichText::new(format!("{state} · {count}")).color(palette.text_weak));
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

impl MonitorView {
    /// Catch up with what happened to `monitor`, maybe in another view.
    fn follow(&mut self, monitor: &Monitor) {
        if std::mem::replace(&mut self.clears, monitor.clears) != monitor.clears {
            self.list = List::default();
            self.fields = None;
        }

        // The fields as they are called now. Those of a telegram that the
        // recording has dropped stay as they were.
        let revision = monitor.names.revision();
        if std::mem::replace(&mut self.names_revision, revision) != revision
            && let Some((number, _)) = self.fields
            && let Some(fields) = monitor.fields_of(number)
        {
            self.fields = Some((number, fields));
        }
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
