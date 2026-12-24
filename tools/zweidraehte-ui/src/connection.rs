//! The connection selector: which interface the operations of a project use.

use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::Duration;

use eframe::egui::containers::menu::{MenuButton, MenuConfig};
use eframe::egui::{Button, PopupCloseBehavior, Ui, vec2};
use zweidraehte_client::connector::FoundInterface;
use zweidraehte_editor::Session;
use zweidraehte_editor::interface::{
    InterfaceSearch, InterfaceSelection, SearchPlan, interface_label, spawn_search, target_for, target_label,
};

use crate::icons;
use crate::language::texts;

/// The interfaces the last search found. One list serves every open project;
/// which of them a project uses is part of its session.
#[derive(Default)]
pub struct Interfaces {
    found: Vec<FoundInterface>,
    /// What stands in the way of a search, or of the interface last chosen.
    notes: Vec<String>,
    search: Option<Receiver<InterfaceSearch>>,
}

/// How often to look whether a running search is done.
const SEARCH_POLL: Duration = Duration::from_millis(100);

const MENU_WIDTH: f32 = 420.0;

impl Interfaces {
    fn start_search(&mut self, plan: SearchPlan) {
        self.notes = plan.notes.clone();
        self.search = Some(spawn_search(plan));
    }

    /// Take the result of a search that is done.
    pub fn poll(&mut self, ui: &Ui) {
        let Some(search) = &self.search else { return };

        match search.try_recv() {
            Ok(InterfaceSearch { found, errors, .. }) => {
                self.found = found;
                self.notes.extend(errors);
                self.search = None;
            }
            Err(TryRecvError::Empty) => ui.ctx().request_repaint_after(SEARCH_POLL),
            Err(TryRecvError::Disconnected) => {
                self.notes.push(texts().search_ended.into());
                self.search = None;
            }
        }
    }

    /// The button that names the interface in use, with the others in its
    /// menu. Nothing is sent to the network before the user asks to search.
    pub fn show_selector(&mut self, ui: &mut Ui, session: &mut Session) {
        let selection = match &session.settings().interface {
            InterfaceSelection::Automatic => texts().automatic.to_owned(),
            InterfaceSelection::Fixed(target) => target_label(target),
        };

        // As wide as most interfaces need, so the toolbar keeps its shape
        // when another one is chosen.
        let label = format!("{}  {selection}  {}", icons::CONNECTION, icons::COLLAPSE);
        let button = MenuButton::from_button(Button::new(label).min_size(vec2(180.0, 0.0)).truncate())
            // The list that a search fills is in this menu.
            .config(MenuConfig::new().close_behavior(PopupCloseBehavior::CloseOnClickOutside));
        let (response, _) = button.ui(ui, |ui| {
            ui.set_min_width(MENU_WIDTH);

            self.show_choices(ui, session);
        });
        response.on_hover_text(texts().interface_help);
    }

    fn show_choices(&mut self, ui: &mut Ui, session: &mut Session) {
        let is_automatic = matches!(session.settings().interface, InterfaceSelection::Automatic);

        let automatic = ui.selectable_label(is_automatic, texts().automatic);
        if automatic.on_hover_text(texts().automatic_help).clicked() {
            session.settings_mut().interface = InterfaceSelection::Automatic;
            ui.close();
        }

        ui.separator();

        let mut chosen = None;
        for interface in &self.found {
            if ui.button(interface_label(interface)).clicked() {
                chosen = Some(target_for(interface, session.credentials()));
            }
        }

        match chosen {
            Some(Ok(target)) => {
                session.settings_mut().interface = InterfaceSelection::Fixed(target);
                self.notes.clear();
                ui.close();
            }
            Some(Err(error)) => self.notes = vec![error.to_string()],
            None => {}
        }

        if self.search.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.weak(texts().searching_interfaces);
            });
        } else {
            let label = if self.found.is_empty() { texts().search_interfaces } else { texts().search_again };
            if ui.button(format!("{} {label}", icons::SEARCH)).clicked() {
                self.start_search(session.search_plan());
            }
        }

        for note in &self.notes {
            ui.colored_label(ui.visuals().warn_fg_color, note);
        }
    }
}
