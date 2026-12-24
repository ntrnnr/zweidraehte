//! The dialog for KNXnet/IP routing: on which network, in which group, as
//! which device, and with which key the tool takes part in it.

use std::net::Ipv4Addr;

use eframe::egui::{ComboBox, Label, RichText, Ui};
use zweidraehte_client::connector::{FoundInterface, LocalNetwork, local_networks};
use zweidraehte_editor::Session;
use zweidraehte_editor::interface::{
    EnteredRouting, InterfaceSelection, KeyChoice, RoutingKey, RoutingProblem, RoutingSelection, RoutingWarning,
    known_groups, routing_warnings,
};
use zweidraehte_project::ProjectDeviceId;

use crate::dialog::{self, Choice, Heading, field};
use crate::icons;
use crate::language::texts;
use crate::report::password_field;
use crate::theme::{Palette, strong};

pub struct RoutingForm {
    entered: EnteredRouting,
    /// The networks of this machine when the dialog was opened.
    networks: Vec<LocalNetwork>,
    /// Whether the project has a backbone key that could be used.
    has_project_key: bool,
    /// The devices that were selected, for which the choice is checked.
    devices: Vec<ProjectDeviceId>,
}

impl RoutingForm {
    /// Routing as it is chosen now, or else what suits the project. `group` is
    /// that of a router that was clicked.
    pub fn new(session: &Session, devices: &[ProjectDeviceId], group: Option<Ipv4Addr>) -> Self {
        let has_project_key = session.has_backbone_key();
        let mut entered = match &session.settings().interface {
            InterfaceSelection::Routing(chosen) => EnteredRouting::from_selection(chosen),
            _ => EnteredRouting::proposed(session.editor().project(), devices, has_project_key),
        };
        if let Some(group) = group {
            entered.group = group.to_string();
        }

        Self {
            entered,
            // Without the list there is still the network the system chooses.
            networks: local_networks().unwrap_or_default(),
            has_project_key,
            devices: devices.to_vec(),
        }
    }

    /// Returns `Some(None)` when it is cancelled, and the choice once there is
    /// one. `found` are the servers that are there now.
    pub fn show(&mut self, ui: &Ui, session: &Session, found: &[&FoundInterface]) -> Option<Option<RoutingSelection>> {
        let project = session.editor().project();
        let checked = self.entered.check(project);

        let heading =
            Heading { id: "routing", icon: icons::CONNECTION, title: texts().routing_choice, width: dialog::WIDTH };
        let choices = [Choice { text: texts().use_interface, answer: true, is_enabled: checked.is_ok() }];

        let answer = dialog::show(ui, &heading, &choices, false, |ui| {
            let palette = Palette::from_ui(ui);
            ui.add(Label::new(texts().routing_help).wrap());
            ui.add_space(4.0);

            self.show_networks(ui);

            let problem = self.entered.check_group().err().map(problem_text);
            field(ui, texts().routing_group, &mut self.entered.group, texts().routing_group_help, problem);
            self.show_groups(ui, session, found);

            let problem = self.entered.check_address(project).err().map(problem_text);
            field(ui, texts().tool_address, &mut self.entered.address, texts().tool_address_help, problem);

            self.show_keys(ui);

            if let Ok(selection) = &checked {
                let found = found.iter().copied();
                let warnings =
                    routing_warnings(project, selection, &self.devices, found, session.interface_knowledge());

                for warning in warnings {
                    ui.add(Label::new(RichText::new(warning_text(&warning)).color(palette.warning)).wrap());
                }
            }
        });

        let is_accepted = answer.or((checked.is_ok() && dialog::is_entered(ui)).then_some(true))?;

        Some(checked.ok().filter(|_| is_accepted))
    }

    fn show_networks(&mut self, ui: &mut Ui) {
        let label = |network: &LocalNetwork| {
            let state = if network.up { "" } else { texts().network_is_down };
            format!("{}  {}{state}", network.name, network.address)
        };

        let chosen = match &self.entered.network {
            None => texts().system_network.to_owned(),
            Some(name) => match self.networks.iter().find(|network| &network.name == name) {
                Some(network) => label(network),
                None => (texts().network_is_gone)(name),
            },
        };

        let name = ui.label(strong(texts().routing_network)).id;
        ComboBox::from_id_salt("network")
            .selected_text(chosen)
            .width(ui.available_width())
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut self.entered.network, None, texts().system_network);
                for network in &self.networks {
                    ui.selectable_value(&mut self.entered.network, Some(network.name.clone()), label(network));
                }
            })
            .response
            .labelled_by(name);
        ui.add_space(4.0);
    }

    /// The groups that are in use somewhere, where there is another one than
    /// that in the field.
    fn show_groups(&mut self, ui: &mut Ui, session: &Session, found: &[&FoundInterface]) {
        let groups = known_groups(session.editor().project(), found.iter().copied());
        let others: Vec<_> =
            groups.into_iter().map(|group| group.to_string()).filter(|group| *group != self.entered.group).collect();
        if others.is_empty() {
            return;
        }

        ui.horizontal_wrapped(|ui| {
            ui.label(texts().groups_in_use);
            for group in others {
                if ui.small_button(&group).clicked() {
                    self.entered.group = group;
                }
            }
        });
        ui.add_space(4.0);
    }

    fn show_keys(&mut self, ui: &mut Ui) {
        ui.label(strong(texts().routing_security));
        ui.radio_value(&mut self.entered.key, KeyChoice::None, texts().plain_routing);
        ui.add_enabled_ui(self.has_project_key, |ui| {
            ui.radio_value(&mut self.entered.key, KeyChoice::Project, texts().project_backbone_key)
                .on_disabled_hover_text(texts().no_project_backbone_key);
        });
        ui.radio_value(&mut self.entered.key, KeyChoice::Entered, texts().other_backbone_key);

        if self.entered.key == KeyChoice::Entered {
            password_field(ui, texts().backbone_key, &mut self.entered.key_text, texts().routing_key_help);

            if !self.entered.key_text.is_empty()
                && let Err(problem) = self.entered.check_key()
            {
                let problem = RichText::new(problem_text(problem)).color(Palette::from_ui(ui).error);
                ui.add(Label::new(problem).wrap());
            }
            ui.add(Label::new(texts().key_is_not_kept).wrap());
        }
        ui.add_space(4.0);
    }
}

/// Routing in one line, for the toolbar.
pub fn routing_label(routing: &RoutingSelection) -> String {
    let label = (texts().routing_as)(&routing.group.to_string(), &routing.address.to_string());

    match routing.key {
        RoutingKey::None => label,
        // An operation would fail with it.
        RoutingKey::Forgotten => format!("{label} · {}", texts().key_is_forgotten),
        _ => format!("{label} · {}", texts().secured_access),
    }
}

fn problem_text(problem: RoutingProblem) -> &'static str {
    match problem {
        RoutingProblem::Group => texts().no_multicast_address,
        RoutingProblem::AddressTaken => texts().tool_address_taken,
        RoutingProblem::Key => texts().no_routing_key,
        // An address that is none, and what is added later.
        _ => texts().no_tool_address,
    }
}

fn warning_text(warning: &RoutingWarning) -> String {
    let line = |area: &u8, line: &u8| format!("{area}.{line}");

    match warning {
        RoutingWarning::UnknownGroup => texts().group_is_unknown.to_owned(),
        RoutingWarning::OtherLine { area, line: number, group } => {
            (texts().line_has_other_group)(&line(area, number), &group.to_string())
        }
        RoutingWarning::AddressElsewhere { area, line: number } => {
            (texts().tool_address_elsewhere)(&line(area, number))
        }
        RoutingWarning::LineIsSecured => texts().line_is_secured.to_owned(),
        RoutingWarning::LineIsPlain => texts().line_is_plain.to_owned(),
        RoutingWarning::UnknownServers(names) => (texts().unknown_routers)(&names.join(", ")),
        // One that was added since is said in the words of the library.
        other => other.to_string(),
    }
}
