//! Which interface the operations of a project use: the selector in the
//! toolbar, the question of an operation that found none it may use, and the
//! credentials of an interface that takes only secure tunnels.
//!
//! ```text
//! selector ──────────── an interface ──┬─────────────────> used from now on
//!                                      └─ credentials ─┘
//! operation ── asks ─── an interface ──┬─────────────────> used by the queue
//!                                      └─ credentials ─┘
//! ```

use std::net::Ipv4Addr;

use eframe::egui::containers::menu::{MenuButton, MenuConfig};
use eframe::egui::text::LayoutJob;
use eframe::egui::{
    Align, Button, Context, Label, Layout, PopupCloseBehavior, Response, RichText, ScrollArea, TextFormat, TextStyle,
    Ui, vec2,
};
use zweidraehte_client::connector::{BusMedium, FoundInterface, InterfaceAccess};
use zweidraehte_client::{BusTarget, SecureCredentials};
use zweidraehte_commissioning::interface::{InterfaceKey, Refusal, UsableInterface, project_device, rank_interfaces};
use zweidraehte_editor::interface::{
    CredentialProblem, EnteredCredentials, InterfaceError, InterfaceSearch, InterfaceSelection, InterfaceWatch,
    ListedInterface, PinnedInterface, is_same_interface, reaches_a_bus, target_for, target_label,
};
use zweidraehte_editor::worker::{InterfaceRequest, NotDirect};
use zweidraehte_editor::{OperationId, Prompt, Session};
use zweidraehte_project::{ProjectDeviceId, format_serial};

use crate::dialog::{self, Choice, Heading, field};
use crate::icons;
use crate::language::texts;
use crate::operations::{label_of_device, label_of_devices};
use crate::report::password_field;
use crate::routing::{RoutingForm, routing_label};
use crate::server::{ServerChoice, ServerForm};
use crate::theme::{Palette, strong};

const MENU_WIDTH: f32 = 460.0;
const DIALOG_WIDTH: f32 = 560.0;
/// How high the list of interfaces gets before it scrolls.
const LIST_HEIGHT: f32 = 320.0;

/// The interfaces that are there now. One list serves every open project;
/// which of them a project uses is part of its session.
#[derive(Default)]
pub struct Interfaces {
    watch: InterfaceWatch,
    /// Whether the list is in sight, so that the search repeats sooner.
    is_shown: bool,
    /// Also list the KNX IP devices that give no access to a bus.
    shows_all: bool,
    /// What stands in the way of the interface chosen last in the menu.
    problem: Option<String>,
    /// The interface chosen in the menu, whose credentials are missing.
    credentials: Option<CredentialForm>,
    routing: Option<RoutingForm>,
    server: Option<ServerForm>,
    question: Option<Question>,
}

/// An operation that asks for an interface.
struct Question {
    operation: OperationId,
    request: InterfaceRequest,
    chosen: Option<FoundInterface>,
    /// Whether the interface belongs to the project from now on.
    is_kept: bool,
    problem: Option<String>,
    credentials: Option<CredentialForm>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    Use,
    EnterCredentials,
    Cancel,
}

impl Interfaces {
    /// Search from now on. Nothing is searched before, so that a test asks no
    /// network.
    pub fn start(&mut self, context: &Context) {
        // The thread is in no window, so it has to name the one that asks.
        let (context, window) = (context.clone(), context.viewport_id());
        self.watch.start(move || context.request_repaint_of(window));
    }

    /// Take the searches that are through.
    pub fn poll(&mut self) {
        // This is what the frame before has shown.
        self.watch.set_shown(std::mem::take(&mut self.is_shown));
        self.watch.poll();
    }

    /// List `found` as if a search had found it.
    #[cfg(test)]
    pub fn take(&mut self, found: Vec<FoundInterface>) {
        self.watch.take(InterfaceSearch { found, errors: Vec::new() });
    }

    // ================================================================================
    // The selector
    // ================================================================================

    /// The button that names the interface in use, with the others in its
    /// menu. `devices` are the selected ones.
    pub fn show_selector(&mut self, ui: &mut Ui, session: &mut Session, devices: &[ProjectDeviceId]) {
        self.watch.set_networks(session.settings().networks.as_deref());

        let pinned = match &session.settings().interface {
            InterfaceSelection::Pinned(pinned) => Some(pinned),
            _ => None,
        };
        self.watch.set_server(pinned.and_then(PinnedInterface::server));
        let is_gone = pinned.is_some_and(|pinned| self.is_gone(pinned));

        let selection = match &session.settings().interface {
            InterfaceSelection::Automatic => texts().automatic.to_owned(),
            InterfaceSelection::Fixed(target) => target_label(target),
            InterfaceSelection::Pinned(pinned) => pinned.label(),
            InterfaceSelection::Routing(routing) => routing_label(routing),
        };

        // As wide as most interfaces need, so the toolbar keeps its shape
        // when another one is chosen.
        let label = format!("{}  {selection}  {}", icons::CONNECTION, icons::COLLAPSE);
        let mut label = RichText::new(label);
        if is_gone {
            label = label.color(Palette::from_ui(ui).warning);
        }
        let button = MenuButton::from_button(Button::new(label).min_size(vec2(180.0, 0.0)).truncate())
            // The checkbox for the other devices is in this menu.
            .config(MenuConfig::new().close_behavior(PopupCloseBehavior::CloseOnClickOutside));
        let (response, _) = button.ui(ui, |ui| {
            ui.set_width(MENU_WIDTH);
            self.is_shown = true;

            self.show_choices(ui, session, devices);
        });
        response.on_hover_text(if is_gone { texts().interface_is_gone } else { texts().interface_help });
    }

    /// The button for the interface that the monitor listens to, with the
    /// others in its menu. No project has a say in it. Returns the one that
    /// was clicked.
    pub fn show_monitor_menu(&mut self, ui: &mut Ui, chosen: Option<&FoundInterface>) -> Option<FoundInterface> {
        let name = chosen.map_or_else(|| texts().choose_interface.to_owned(), name_of);
        let label = format!("{}  {name}  {}", icons::CONNECTION, icons::COLLAPSE);
        let button = MenuButton::from_button(Button::new(label).min_size(vec2(220.0, 0.0)).truncate())
            .config(MenuConfig::new().close_behavior(PopupCloseBehavior::CloseOnClickOutside));

        let (_, menu) = button.ui(ui, |ui| {
            ui.set_width(MENU_WIDTH);
            self.is_shown = true;

            let is_chosen = |found: &FoundInterface| chosen.is_some_and(|chosen| is_same_interface(chosen, found));
            let clicked =
                self.show_list(ui, is_chosen, |_| String::new(), can_be_monitored, texts().routing_is_secured);
            if clicked.is_some() {
                ui.close();
            }

            clicked
        });

        menu?.inner
    }

    /// The interface that operations with `devices` would use, for the monitor
    /// to start with, and what it takes to get into it. `None` where the user
    /// has to say.
    ///
    /// TODO: The connection that the program was started with, which has no
    /// interface to show.
    pub fn preferred(
        &self,
        session: &Session,
        devices: &[ProjectDeviceId],
    ) -> Option<(FoundInterface, Option<SecureCredentials>)> {
        let present = self.watch.interfaces().iter().filter(|listed| !listed.is_missing());
        let found: Vec<_> = present.map(|listed| listed.interface.clone()).collect();

        let interface = match &session.settings().interface {
            InterfaceSelection::Pinned(pinned) => found.into_iter().find(|found| pinned.is(found))?,
            InterfaceSelection::Automatic => {
                let project = session.editor().project();
                // One without a place says nothing about the way to it.
                let is_placed =
                    |id: &&ProjectDeviceId| project.devices.get(*id).is_some_and(|device| device.place.is_some());
                let devices: Vec<_> = devices.iter().filter(is_placed).cloned().collect();
                if devices.is_empty() {
                    return None;
                }

                let ranking = rank_interfaces(project, &devices, &found, session.interface_knowledge()).ok()?;
                ranking.usable.into_iter().next()?.found
            }
            _ => return None,
        };

        let credentials = match target_for(&interface, session.credentials()) {
            Ok(BusTarget::IpSecureTunnel(tunnel)) => Some(tunnel.credentials),
            _ => None,
        };

        Some((interface, credentials))
    }

    /// Whether the last search did not find the interface chosen by hand.
    fn is_gone(&self, pinned: &PinnedInterface) -> bool {
        let is_there = |listed: &ListedInterface| !listed.is_missing() && pinned.is(&listed.interface);

        self.watch.has_searched() && !self.watch.interfaces().iter().any(is_there)
    }

    fn show_choices(&mut self, ui: &mut Ui, session: &mut Session, devices: &[ProjectDeviceId]) {
        let palette = Palette::from_ui(ui);

        let selection = session.settings().interface.clone();
        let is_automatic = matches!(selection, InterfaceSelection::Automatic);
        let automatic = ui.selectable_label(is_automatic, texts().automatic);
        if automatic.on_hover_text(texts().automatic_help).clicked() {
            self.use_selection(session, InterfaceSelection::Automatic);
            if self.problem.is_none() {
                ui.close();
            }
        }
        if let Some(outlook) = self.outlook(session, devices) {
            ui.add(Label::new(RichText::new(outlook).small().color(palette.text_weak)).wrap());
        }

        if let InterfaceSelection::Pinned(pinned) = &selection
            && self.is_gone(pinned)
        {
            let gone = format!("{}: {}", pinned.label(), texts().interface_is_gone);
            ui.add(Label::new(RichText::new(gone).color(palette.warning)).wrap());
        }

        ui.separator();

        let is_in_use =
            |found: &FoundInterface| matches!(&selection, InterfaceSelection::Pinned(pinned) if pinned.is(found));
        if let Some(chosen) =
            self.show_list(ui, is_in_use, |found| standing(session, found), reaches_a_bus, texts().only_routes)
        {
            self.choose(session, devices, chosen);
            // A problem is said in the menu.
            if self.problem.is_none() {
                ui.close();
            }
        }

        ui.separator();
        let is_routing = matches!(selection, InterfaceSelection::Routing(_));
        if ui.selectable_label(is_routing, format!("{} …", texts().choose_routing)).clicked() {
            self.problem = None;
            self.routing = Some(RoutingForm::new(session, devices, None));
            ui.close();
        }

        if ui.selectable_label(false, format!("{} …", texts().choose_server)).clicked() {
            self.problem = None;
            self.server = Some(ServerForm::new(session, devices));
            ui.close();
        }

        // Whether credentials are right shows only when an operation uses
        // them, so other ones can be entered for the interface in use.
        let listed = self.watch.interfaces().iter().map(|listed| &listed.interface);
        let secured = listed.filter(|found| takes_secure_tunnels(found)).find(|found| is_in_use(found)).cloned();
        if let Some(secured) = secured
            && ui.button(format!("{}  {}", icons::KEY, texts().enter_credentials)).clicked()
        {
            self.credentials = Some(CredentialForm::new(secured));
            ui.close();
        }

        if let Some(problem) = &self.problem {
            ui.add(Label::new(RichText::new(problem).color(palette.warning)).wrap());
        }
    }

    /// What the automatic choice for `devices` comes to with the interfaces
    /// that are there now. `None` where there is nothing to say about it.
    fn outlook(&self, session: &Session, devices: &[ProjectDeviceId]) -> Option<String> {
        if devices.is_empty() || !self.watch.has_searched() {
            return None;
        }

        let project = session.editor().project();
        let present = self.watch.interfaces().iter().filter(|listed| !listed.is_missing());
        let found: Vec<_> = present.map(|listed| listed.interface.clone()).collect();
        let ranking = rank_interfaces(project, devices, &found, session.interface_knowledge()).ok()?;

        Some(match ranking.usable.first() {
            Some(nearest) => (texts().automatic_uses)(&usable_label(session, nearest)),
            None => texts().automatic_asks.to_owned(),
        })
    }

    /// Use `chosen` for every operation from now on, or ask for what it takes
    /// to get into it.
    fn choose(&mut self, session: &mut Session, devices: &[ProjectDeviceId], chosen: FoundInterface) {
        self.problem = None;
        if let Some(group) = routing_group(&chosen) {
            self.routing = Some(RoutingForm::new(session, devices, Some(group)));
            return;
        }

        // An operation looks the interface up again when it starts. This only
        // finds out what is missing to get into it.
        match target_for(&chosen, session.credentials()) {
            Ok(_) => {
                if let Some(pinned) = PinnedInterface::of(&chosen) {
                    self.use_selection(session, InterfaceSelection::Pinned(pinned));
                }
            }
            Err(InterfaceError::SecureTunnel(_)) => self.credentials = Some(CredentialForm::new(chosen)),
            Err(error) => self.problem = Some(describe_error(&error)),
        }
    }

    fn use_selection(&mut self, session: &mut Session, selection: InterfaceSelection) {
        self.problem = session.use_interface(selection).err().map(|error| describe_error(&error));
    }

    // ================================================================================
    // The list
    // ================================================================================

    /// The interfaces that are there, and the checkbox for the devices that
    /// are none. Returns the one that was clicked. `standing` says what is to
    /// be known of an interface, if anything, and `can_be_used` which ones can
    /// be clicked. `why_not` is for the others that reach a bus.
    fn show_list(
        &mut self,
        ui: &mut Ui,
        is_selected: impl Fn(&FoundInterface) -> bool,
        standing: impl Fn(&FoundInterface) -> String,
        can_be_used: impl Fn(&FoundInterface) -> bool,
        why_not: &str,
    ) -> Option<FoundInterface> {
        let palette = Palette::from_ui(ui);
        let mut clicked = None;

        let listed = self.watch.interfaces().iter();
        let listed: Vec<_> = listed.filter(|listed| self.shows_all || reaches_a_bus(&listed.interface)).collect();

        ScrollArea::vertical().id_salt("found interfaces").max_height(LIST_HEIGHT).auto_shrink([false, true]).show(
            ui,
            |ui| {
                ui.with_layout(Layout::top_down_justified(Align::LEFT), |ui| {
                    for listed in &listed {
                        let found = &listed.interface;
                        let row = show_row(ui, listed, is_selected(found), can_be_used(found), &standing(found));
                        let why_not = if reaches_a_bus(found) { why_not } else { texts().no_bus_access_help };
                        if row.on_disabled_hover_text(why_not).clicked() {
                            clicked = Some(found.clone());
                        }
                    }
                });
            },
        );

        if !self.watch.has_searched() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.weak(texts().searching_interfaces);
            });
        } else if listed.is_empty() {
            ui.weak(texts().no_interfaces);
        }
        for note in self.watch.notes() {
            ui.add(Label::new(RichText::new(note).color(palette.warning)).wrap());
        }

        ui.checkbox(&mut self.shows_all, texts().show_all_devices).on_hover_text(texts().show_all_devices_help);

        clicked
    }

    // ================================================================================
    // Dialogs
    // ================================================================================

    /// Show what has to be answered before anything else. Returns whether
    /// there is something.
    pub fn show_dialog(&mut self, ui: &Ui, session: &mut Session) -> bool {
        self.follow_question(session);

        if let Some(mut question) = self.question.take() {
            if !self.show_question(ui, session, &mut question) {
                self.question = Some(question);
            }
            return true;
        }

        if let Some(mut form) = self.routing.take() {
            // The routers in the group are to be up to date.
            self.is_shown = true;

            let found: Vec<_> = self.watch.interfaces().iter().map(|listed| &listed.interface).collect();
            match form.show(ui, session, &found) {
                Some(Some(selection)) => self.use_selection(session, InterfaceSelection::Routing(selection)),
                Some(None) => {}
                None => self.routing = Some(form),
            }
            return true;
        }

        if let Some(mut form) = self.server.take() {
            match form.show(ui) {
                Some(Some(ServerChoice::Found(found))) => {
                    self.choose(session, &form.devices, found);
                }
                Some(Some(ServerChoice::Silent(server))) => {
                    self.use_selection(session, InterfaceSelection::Pinned(PinnedInterface::at(server)));
                }
                Some(None) => {}
                None => self.server = Some(form),
            }
            return true;
        }

        let Some(mut form) = self.credentials.take() else { return false };
        match form.show(ui) {
            Some(true) => {
                form.give_to(session);
                self.choose(session, &[], form.interface);
            }
            Some(false) => {}
            None => self.credentials = Some(form),
        }

        true
    }

    /// Ask what the running operation asks now.
    fn follow_question(&mut self, session: &Session) {
        let asked = session.running().and_then(|operation| match operation.prompt() {
            Some(Prompt::Interface(request)) => Some((operation.id(), request)),
            _ => None,
        });
        let Some((operation, request)) = asked else {
            self.question = None;
            return;
        };

        let is_known = |question: &Question| question.operation == operation && question.request == *request;
        if self.question.as_ref().is_some_and(is_known) {
            return;
        }

        // The operation has searched on its own, and its reasons are about
        // what it found.
        self.watch.take(InterfaceSearch { found: request.found.clone(), errors: request.notes.clone() });
        self.question = Some(Question {
            operation,
            request: request.clone(),
            chosen: None,
            is_kept: false,
            problem: None,
            credentials: None,
        });
    }

    /// Returns whether the question is answered.
    fn show_question(&mut self, ui: &Ui, session: &mut Session, question: &mut Question) -> bool {
        self.is_shown = true;

        // The credentials take the place of the list, and give it back.
        if let Some(form) = &mut question.credentials {
            return match form.show(ui) {
                Some(true) => {
                    form.give_to(session);
                    question.credentials = None;
                    question.answer(session)
                }
                Some(false) => {
                    question.credentials = None;
                    false
                }
                None => false,
            };
        }

        let heading = Heading {
            id: "interface question",
            icon: icons::CONNECTION,
            title: texts().choose_interface,
            width: DIALOG_WIDTH,
        };
        let mut choices =
            vec![Choice { text: texts().use_interface, answer: Answer::Use, is_enabled: question.chosen.is_some() }];
        // Also where there are some already: they may be the wrong ones.
        if question.chosen.as_ref().is_some_and(takes_secure_tunnels) {
            choices.push(Choice::new(texts().enter_credentials, Answer::EnterCredentials));
        }

        let answer = dialog::show(ui, &heading, &choices, Answer::Cancel, |ui| {
            let palette = Palette::from_ui(ui);
            if !question.request.devices.is_empty() {
                ui.add(Label::new(strong(label_of_devices(session, &question.request.devices))).wrap());
            }

            let intro = if question.request.refused.is_empty() {
                texts().asks_without_interface
            } else {
                texts().asks_interface
            };
            ui.add(Label::new(intro).wrap());
            ui.add_space(4.0);

            let chosen = question.chosen.clone();
            let is_selected = |found: &FoundInterface| chosen.as_ref().is_some_and(|it| is_same_interface(it, found));
            let refused = &question.request.refused;
            let reason = |found: &FoundInterface| {
                let refused = refused.iter().find(|refused| is_same_interface(&refused.found, found));
                refused.map_or_else(|| standing(session, found), |refused| describe_refusal(session, &refused.reason))
            };
            if let Some(clicked) = self.show_list(ui, is_selected, reason, opens_a_bus, texts().only_routes) {
                question.chosen = Some(clicked);
                question.problem = None;
            }

            ui.separator();
            let can_remember = question.chosen.as_ref().is_some_and(Session::can_remember);
            ui.add_enabled_ui(can_remember, |ui| {
                ui.checkbox(&mut question.is_kept, texts().remember_interface)
                    .on_hover_text(texts().remember_interface_help)
                    .on_disabled_hover_text(texts().cannot_remember_interface);
            });

            if let Some(problem) = &question.problem {
                ui.add(Label::new(RichText::new(problem).color(palette.error)).wrap());
            }
        });

        match answer {
            Some(Answer::Use) => question.answer(session),
            Some(Answer::EnterCredentials) => {
                question.credentials = question.chosen.clone().map(CredentialForm::new);
                false
            }
            Some(Answer::Cancel) => {
                if let Some(operation) = session.running_mut() {
                    // One that does not ask any more has gone on by itself.
                    let _ = operation.decline();
                }
                true
            }
            None => false,
        }
    }
}

impl Question {
    /// Go on with the interface chosen. Returns whether the operation does.
    fn answer(&mut self, session: &mut Session) -> bool {
        let Some(chosen) = &self.chosen else { return false };
        let is_kept = self.is_kept && Session::can_remember(chosen);

        match session.choose_interface(chosen, is_kept) {
            Ok(()) => return true,
            Err(InterfaceError::SecureTunnel(_)) => self.credentials = Some(CredentialForm::new(chosen.clone())),
            Err(error) => self.problem = Some(describe_error(&error)),
        }

        false
    }
}

// ================================================================================
// Credentials
// ================================================================================

/// What gets into an interface that takes only secure tunnels.
pub struct CredentialForm {
    interface: FoundInterface,
    pub entered: EnteredCredentials,
    wants_focus: bool,
}

impl CredentialForm {
    pub fn new(interface: FoundInterface) -> Self {
        // The first user is there on every interface.
        let entered = EnteredCredentials { user: "1".into(), ..EnteredCredentials::default() };

        Self { interface, entered, wants_focus: true }
    }

    fn give_to(&self, session: &mut Session) {
        session.enter_credentials(&self.interface, &self.entered).expect("the form only goes on with valid ones");
    }

    /// Returns whether to go on, once that is decided. What was entered is
    /// valid then.
    pub fn show(&mut self, ui: &Ui) -> Option<bool> {
        let checked = self.entered.check().map(|_| ());
        let heading =
            Heading { id: "credentials", icon: icons::KEY, title: texts().interface_credentials, width: dialog::WIDTH };
        let choices = [Choice { text: texts().connect, answer: true, is_enabled: checked.is_ok() }];

        let answer = dialog::show(ui, &heading, &choices, false, |ui| {
            let palette = Palette::from_ui(ui);
            ui.label(strong(name_of(&self.interface)));
            ui.add(Label::new(texts().asks_credentials).wrap());
            ui.add_space(4.0);

            let problem = (checked == Err(CredentialProblem::User)).then_some(texts().no_tunnel_user);
            field(ui, texts().tunnel_user, &mut self.entered.user, texts().tunnel_user_help, problem);
            let password =
                password_field(ui, texts().password, &mut self.entered.password, texts().tunnel_password_help);
            if std::mem::take(&mut self.wants_focus) {
                password.request_focus();
            }
            password_field(
                ui,
                texts().authentication_code,
                &mut self.entered.authentication_code,
                texts().authentication_code_help,
            );

            if self.entered.authentication_code.is_empty() {
                ui.add_space(4.0);
                let warning = RichText::new(texts().without_authentication_code).color(palette.warning);
                ui.add(Label::new(warning).wrap());
            }
            ui.add_space(4.0);
            ui.add(Label::new(texts().credentials_are_not_kept).wrap());
        });

        let answer = answer.or((checked.is_ok() && dialog::is_entered(ui)).then_some(true))?;

        // It was checked before this frame, in which the fields may have
        // changed. They say what is wrong now.
        (!answer || self.entered.check().is_ok()).then_some(answer)
    }
}

// ================================================================================
// Words
// ================================================================================

/// One interface: its name, how it is reached, and what the project knows of
/// it.
fn show_row(ui: &mut Ui, listed: &ListedInterface, is_selected: bool, can_be_used: bool, standing: &str) -> Response {
    let palette = Palette::from_ui(ui);
    let found = &listed.interface;

    let colour = if can_be_used { palette.text } else { palette.text_weak };
    let name = TextFormat::simple(TextStyle::Body.resolve(ui.style()), colour);
    let details = TextFormat::simple(TextStyle::Small.resolve(ui.style()), palette.text_weak);

    let mut text = LayoutJob::default();
    text.append(&name_of(found), 0.0, name);
    text.append(&format!("\n{}", access_of(found)), 0.0, details.clone());
    if !standing.is_empty() {
        text.append(&format!("\n{standing}"), 0.0, details.clone());
    }
    if listed.is_missing() {
        let missing = TextFormat { color: palette.warning, ..details };
        text.append(&format!("\n{}", texts().does_not_answer_now), 0.0, missing);
    }

    ui.add_enabled(can_be_used, Button::selectable(is_selected, text).wrap())
}

/// The group of a router that offers no tunnel, which can only be used by
/// routing.
fn routing_group(found: &FoundInterface) -> Option<Ipv4Addr> {
    match found.access {
        InterfaceAccess::Ip { tunnelling: false, routing, .. } => routing,
        _ => None,
    }
}

/// Whether the monitor can listen to a bus through the interface. The key of a
/// secured routing group is in a project, which the monitor does not know.
fn can_be_monitored(found: &FoundInterface) -> bool {
    match found.access {
        InterfaceAccess::Ip { tunnelling: false, routing: Some(_), secured, .. } => !secured.routing,
        _ => reaches_a_bus(found),
    }
}

/// Whether the interface answers an operation that asks for one.
///
/// TODO: Routing takes more than a click, so a router without tunnels is no
/// answer yet. It has to be chosen before the operation starts.
fn opens_a_bus(found: &FoundInterface) -> bool {
    matches!(found.access, InterfaceAccess::Ip { tunnelling: true, .. } | InterfaceAccess::Usb { .. })
}

pub fn takes_secure_tunnels(found: &FoundInterface) -> bool {
    matches!(found.access, InterfaceAccess::Ip { tunnelling: true, secured, .. } if secured.tunnelling)
}

pub fn name_of(found: &FoundInterface) -> String {
    let name = if found.name.is_empty() { texts().unnamed_interface } else { found.name.as_str() };

    match found.individual_address {
        Some(address) => format!("{address} {name}"),
        None => name.to_owned(),
    }
}

/// Where the interface is and what it offers.
fn access_of(found: &FoundInterface) -> String {
    let mut parts = Vec::new();

    match &found.access {
        InterfaceAccess::Ip { control, tunnelling, routing, secured, .. } => {
            let (offer, is_secured) = match (tunnelling, routing) {
                (true, _) => ((texts().tunnels_at)(&control.to_string()), secured.tunnelling),
                (false, Some(group)) => {
                    ((texts().routes_on)(&control.to_string(), &group.to_string()), secured.routing)
                }
                (false, None) => ((texts().no_bus_access)(&control.to_string()), false),
            };
            parts.push(offer);
            if is_secured {
                parts.push(texts().secured_access.to_owned());
            }
        }
        InterfaceAccess::Usb { vendor_id, product_id, path } => {
            parts.push(format!("USB {vendor_id:04X}:{product_id:04X}"));
            // Two of one model have the same name.
            parts.push(match &found.serial_number {
                Some(serial) => format_serial(serial),
                None => path.rsplit(['/', '\\']).next().unwrap_or(path).to_owned(),
            });
        }
        _ => {}
    }

    if let Some(medium) = found.medium {
        let medium = match medium {
            BusMedium::Tp1 => Some("TP"),
            BusMedium::Pl110 => Some("PL"),
            BusMedium::Rf => Some("RF"),
            BusMedium::Ip => Some("IP"),
            _ => None,
        };
        parts.extend(medium.map(str::to_owned));
    }
    if let Some(tunnels) = found.tunnels {
        parts.push((texts().free_tunnels)(tunnels.free, tunnels.total));
    }

    parts.join(" · ")
}

/// What the project has to do with the interface.
fn standing(session: &Session, found: &FoundInterface) -> String {
    let project = session.editor().project();

    if let Some(device) = project_device(project, found) {
        return (texts().is_project_device)(&label_of_device(project, &device.id));
    }

    let is_confirmed = InterfaceKey::of(found).is_some_and(|key| session.interface_knowledge().is_confirmed(&key));
    if is_confirmed { texts().is_confirmed_interface } else { texts().is_unknown_interface }.to_owned()
}

/// The interface an operation has chosen, in one line.
pub fn usable_label(session: &Session, interface: &UsableInterface) -> String {
    let name = match &interface.device {
        Some(device) => label_of_device(session.editor().project(), device),
        None => name_of(&interface.found),
    };

    match interface.couplers {
        Some(couplers) => format!("{name}, {}", (texts().couplers_between)(couplers)),
        None => name,
    }
}

fn describe_refusal(session: &Session, reason: &Refusal) -> String {
    let name = |device: &ProjectDeviceId| label_of_device(session.editor().project(), device);

    match reason {
        Refusal::Unknown => texts().is_unknown_interface.to_owned(),
        Refusal::OtherSerial { device } => (texts().has_other_serial)(&name(device)),
        Refusal::OtherAddress { device, reported } => (texts().has_other_address)(&name(device), &reported.to_string()),
        Refusal::Credentials(_) => texts().lacks_credentials.to_owned(),
        Refusal::Connection(error) => (texts().cannot_connect)(error),
        // One that was added since is said in the words of the library.
        other => other.to_string(),
    }
}

/// Why an operation has no connection to its IP device itself.
pub fn describe_not_direct(session: &Session, reason: &NotDirect) -> String {
    match reason {
        NotDirect::NoSerialNumber => texts().lacks_serial_number.to_owned(),
        NotDirect::NotFound => texts().not_on_the_network.to_owned(),
        NotDirect::NotInProgrammingMode => texts().nothing_in_programming_mode.to_owned(),
        NotDirect::SeveralInProgrammingMode(count) => (texts().several_in_programming_mode)(*count),
        NotDirect::OtherDevice(device) => {
            (texts().other_in_programming_mode)(&label_of_device(session.editor().project(), device))
        }
        NotDirect::NoDeviceManagement => texts().lacks_device_management.to_owned(),
        NotDirect::OtherAddress(address) => (texts().keeps_other_address)(&address.to_string()),
        NotDirect::SecuredAddress(address) => (texts().secures_other_address)(&address.to_string()),
        NotDirect::UnloadsAddress => texts().unloads_over_bus.to_owned(),
        NotDirect::Credentials(_) => texts().lacks_management_password.to_owned(),
        NotDirect::Connection(error) => error.clone(),
        // One that was added since is said in the words of the library.
        other => other.to_string(),
    }
}

fn describe_error(error: &InterfaceError) -> String {
    match error {
        InterfaceError::RoutingOnly => texts().only_routes.to_owned(),
        InterfaceError::NotRemembered(reason) => (texts().not_remembered)(reason),
        other => other.to_string(),
    }
}
