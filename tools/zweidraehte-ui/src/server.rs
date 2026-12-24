//! The dialog for a KNXnet/IP server by its IP address, for networks that pass
//! on no multicast and so keep a search from finding it.
//!
//! ```text
//! typed ── Use ── the server is asked ──┬─ it answers ──────────> chosen
//!                                       └─ silent ── Use anyway ─> chosen
//! ```

use std::net::SocketAddrV4;

use eframe::egui::{Label, RichText, Ui};
use zweidraehte_client::connector::FoundInterface;
use zweidraehte_editor::Session;
use zweidraehte_editor::interface::{EnteredServer, ServerProblem, ServerQuery, reaches_a_bus};
use zweidraehte_project::ProjectDeviceId;

use crate::dialog::{self, Choice, Heading, field};
use crate::icons;
use crate::language::texts;
use crate::theme::Palette;

pub struct ServerForm {
    entered: EnteredServer,
    /// The servers that ETS used for the project, with their names.
    known: Vec<(String, SocketAddrV4)>,
    /// The devices that were selected when the dialog was opened.
    pub devices: Vec<ProjectDeviceId>,
    asked: Option<(SocketAddrV4, ServerQuery)>,
    /// The server that did not answer. It can be used all the same, for a time
    /// when it does.
    silent: Option<SocketAddrV4>,
    problem: Option<String>,
    wants_focus: bool,
}

/// The server somebody entered.
pub enum ServerChoice {
    Found(FoundInterface),
    /// It did not answer, and is to be used later.
    Silent(SocketAddrV4),
}

impl ServerForm {
    pub fn new(session: &Session, devices: &[ProjectDeviceId]) -> Self {
        // Without the file, the address can still be typed.
        let (known, problem) = match session.ets_servers() {
            Ok(known) => (known, None),
            Err(error) => (Vec::new(), Some(error.to_string())),
        };

        Self {
            entered: EnteredServer::default(),
            known,
            devices: devices.to_vec(),
            asked: None,
            silent: None,
            problem,
            wants_focus: true,
        }
    }

    /// Returns `Some(None)` when it is cancelled, and the choice once there is
    /// one.
    pub fn show(&mut self, ui: &Ui) -> Option<Option<ServerChoice>> {
        if let Some(found) = self.take_answer() {
            return Some(Some(ServerChoice::Found(found)));
        }

        let checked = self.entered.check();
        let is_silent = checked.is_ok() && checked.ok() == self.silent;
        let use_it = if is_silent { texts().use_anyway } else { texts().use_interface };
        let is_enabled = checked.is_ok() && self.asked.is_none();

        let heading =
            Heading { id: "server", icon: icons::CONNECTION, title: texts().server_choice, width: dialog::WIDTH };
        let choices = [Choice { text: use_it, answer: true, is_enabled }];
        let answer = dialog::show(ui, &heading, &choices, false, |ui| self.show_fields(ui, is_silent));
        let is_accepted = answer.or((is_enabled && dialog::is_entered(ui)).then_some(true))?;

        let Some(server) = checked.ok().filter(|_| is_accepted) else { return Some(None) };
        if is_silent {
            return Some(Some(ServerChoice::Silent(server)));
        }

        let context = ui.ctx().clone();
        self.problem = None;
        self.asked = Some((server, ServerQuery::start(server, move || context.request_repaint())));

        None
    }

    fn show_fields(&mut self, ui: &mut Ui, is_silent: bool) {
        let palette = Palette::from_ui(ui);
        ui.add(Label::new(texts().server_help).wrap());
        ui.add_space(4.0);

        ui.add_enabled_ui(self.asked.is_none(), |ui| {
            // An empty field is not wrong yet.
            let problem = self.entered.check_address().err().filter(|_| !self.entered.address.is_empty());
            let address =
                field(ui, texts().server_address, &mut self.entered.address, "192.168.1.10", problem.map(problem_text));
            if std::mem::take(&mut self.wants_focus) {
                address.request_focus();
            }

            let problem = self.entered.check_port().err().map(problem_text);
            field(ui, texts().server_port, &mut self.entered.port, "3671", problem);

            if !self.known.is_empty() {
                ui.label(texts().ets_servers);
                for (name, server) in &self.known {
                    if ui.small_button(format!("{name}  {server}")).clicked() {
                        self.entered =
                            EnteredServer { address: server.ip().to_string(), port: server.port().to_string() };
                    }
                }
                ui.add_space(4.0);
            }
        });

        if let Some((server, _)) = &self.asked {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.weak((texts().asking_server)(&server.to_string()));
            });
        }
        if is_silent {
            ui.add(Label::new(RichText::new(texts().server_is_silent).color(palette.warning)).wrap());
        }
        if let Some(problem) = &self.problem {
            ui.add(Label::new(RichText::new(problem).color(palette.error)).wrap());
        }
    }

    /// The server, once it has answered and is of use.
    fn take_answer(&mut self) -> Option<FoundInterface> {
        let (server, query) = self.asked.as_mut()?;
        let answer = query.poll()?;
        let server = *server;
        self.asked = None;

        match answer {
            Ok(Some(found)) if reaches_a_bus(&found) => return Some(found),
            Ok(Some(_)) => self.problem = Some(texts().no_bus_access_help.to_owned()),
            Ok(None) => self.silent = Some(server),
            Err(error) => self.problem = Some(error),
        }

        None
    }
}

fn problem_text(problem: ServerProblem) -> &'static str {
    match problem {
        ServerProblem::Port => texts().no_server_port,
        // An address that is none, and what is added later.
        _ => texts().no_server_address,
    }
}
