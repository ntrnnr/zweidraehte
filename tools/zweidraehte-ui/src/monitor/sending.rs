//! What is filled in to send a telegram to a group address.
//!
//! The same form is a bar below the list of telegrams, and a dialog for a group
//! address of a project. Only the bar has a field for the address.

use eframe::egui::{Button, ComboBox, Key, Label, RichText, TextEdit, Ui, Widget};
use zweidraehte_client::GroupAddress;
use zweidraehte_dissect::{Destination, Summary, Value};
use zweidraehte_editor::monitor::{GroupCommand, GroupRequest};
use zweidraehte_ets_files::vocabulary::{EncodedValue, EntryProblem, Format, Input, InputPart};

use super::names::{Names, octets_of};
use super::protection::Protection;
use crate::language::texts;
use crate::theme::Palette;
use crate::widgets::name_button;

/// How wide the field for a number is, and that for a text.
const NUMBER_WIDTH: f32 = 90.0;
const TEXT_WIDTH: f32 = 160.0;

/// The highest value that shares an octet with the service.
const MAX_SHORT: u8 = 0x3F;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Service {
    #[default]
    Write,
    Read,
    Respond,
}

/// The bar, with all there is to choose.
#[derive(Default)]
pub struct SendForm {
    address: String,
    service: Service,
    value: ValueEntry,
}

/// The fields for a value, as the data type of the group address wants them.
#[derive(Default)]
pub struct ValueEntry {
    /// The group address and the data type that the fields are for.
    basis: Option<(GroupAddress, String)>,
    /// A text for each part of the value.
    entered: Vec<String>,
    /// The octets where no data type is known, and whether they are up to 6
    /// bits that share an octet with the service.
    ///
    /// TODO: A data type of the user's choice, where the project has none.
    octets: String,
    is_long: bool,
}

impl SendForm {
    /// Fill in a telegram that was recorded.
    pub fn fill(&mut self, telegram: &Summary, names: &Names) {
        let Some(Destination::Group(group)) = telegram.destination else { return };

        self.address = group.to_string();
        self.service = match (&telegram.value, telegram.service.as_ref()) {
            (None, _) => Service::Read,
            (_, "A_GroupValue_Response") => Service::Respond,
            _ => Service::Write,
        };
        self.value.fill(group, telegram.value.as_ref(), names);
    }

    /// Draw the fields and the button. Returns what is to be sent.
    pub fn show(&mut self, ui: &mut Ui, protection: Protection<'_>, can_send: bool) -> Option<GroupRequest> {
        let names = protection.names;
        let to = ui.label(texts().send_to).id;
        let address = TextEdit::singleline(&mut self.address).id_salt("send to").hint_text("1/2/3").desired_width(70.0);
        address.ui(ui).labelled_by(to).on_hover_text(texts().send_address);
        // Every device belongs to 0/0/0, which is for broadcasts (03/03/02 §1.4.3).
        let group = self.address.trim().parse::<GroupAddress>().ok().filter(|group| group.0 != [0, 0]);
        if let Some(name) = group.and_then(|group| names.group_name(group)) {
            ui.label(name);
        }

        let name = |service| match service {
            Service::Write => texts().send_write,
            Service::Read => texts().send_read,
            Service::Respond => texts().send_respond,
        };
        let service = ComboBox::from_id_salt("send service").width(90.0).selected_text(name(self.service));
        let service = service.show_ui(ui, |ui| {
            for service in [Service::Write, Service::Read, Service::Respond] {
                ui.selectable_value(&mut self.service, service, name(service));
            }
        });
        name_button(service.response, texts().monitor_service);

        let mut is_entered = false;
        let mut value = None;
        let mut problem = None;
        if self.service != Service::Read {
            is_entered = self.value.show(ui, group, names);

            match self.value.check(group, names) {
                Ok(checked) => value = Some(checked),
                Err(error) => problem = Some(error),
            }
        }
        let key = group.map_or(Ok(None), |group| protection.of_value(group));
        let secured = key.as_ref().err().map(|reason| (*reason).to_owned());
        let is_unknown = group.is_none() && !self.address.trim().is_empty();
        let problem = secured.or(is_unknown.then(|| texts().send_no_address.to_owned())).or(problem);

        let service = match (self.service, value) {
            (Service::Read, _) => Some(GroupCommand::Read),
            (Service::Write, Some(value)) => Some(GroupCommand::Write(value)),
            (Service::Respond, Some(value)) => Some(GroupCommand::Respond(value)),
            (_, None) => None,
        };
        let request = group.zip(service).map(|(group, service)| GroupRequest { group, service });
        let request = request.filter(|_| can_send && problem.is_none());

        let is_clicked = ui.add_enabled(request.is_some(), Button::new(texts().send)).clicked();
        if let Some(problem) = problem.filter(|problem| !problem.is_empty()) {
            ui.colored_label(Palette::from_ui(ui).warning, problem);
        } else if let Ok(Some(_)) = key {
            ui.add(Label::new(RichText::new(texts().send_will_be_secured).weak()).wrap());
        }

        request.filter(|_| is_clicked || is_entered)
    }
}

impl ValueEntry {
    /// Fill in a value that is known, or else what is the first to choose.
    pub fn fill(&mut self, group: GroupAddress, value: Option<&Value>, names: &Names) {
        let known = names.data_type(group);
        self.basis = Some((group, known.map(|(id, _)| id.to_owned()).unwrap_or_default()));
        self.octets = value.map(octets_of).unwrap_or_default();
        self.is_long = matches!(value, Some(Value::Octets(_)));

        let Some((_, format)) = known else { return };
        let read = match value {
            Some(Value::Short(value)) => format.decode_short(*value).ok(),
            Some(Value::Octets(octets)) => format.decode(octets).ok(),
            _ => None,
        };
        self.entered = match read {
            Some(parts) => format.as_entered(&parts),
            None => format.inputs().iter().map(first_of).collect(),
        };
    }

    /// Draw the fields. Returns whether Enter was pressed in one of them.
    pub fn show(&mut self, ui: &mut Ui, group: Option<GroupAddress>, names: &Names) -> bool {
        let known = group.and_then(|group| names.data_type(group));

        // Another type has other fields, and what was meant for one group
        // address is not to be sent to the next by accident.
        let id = known.map(|(id, _)| id).unwrap_or_default();
        if let Some(group) = group
            && self.basis.as_ref().is_none_or(|(old, basis)| *old != group || basis != id)
        {
            self.fill(group, None, names);
        }

        let Some((_, format)) = known else { return self.show_octets(ui) };

        let mut is_entered = false;
        for (index, (part, text)) in format.inputs().iter().zip(&mut self.entered).enumerate() {
            let name = if part.name.is_empty() { texts().monitor_value } else { part.name };
            ui.push_id(("value", index), |ui| {
                let label = ui.label(name).id;

                match &part.input {
                    Input::Choice(choices) => {
                        let chosen = choices.iter().find(|(code, _)| code.to_string() == *text);
                        let shown = chosen.map_or(text.as_str(), |(_, name)| name).to_owned();
                        let combo = ComboBox::from_id_salt("choice").selected_text(shown);
                        let combo = combo.show_ui(ui, |ui| {
                            for (code, name) in choices {
                                ui.selectable_value(text, code.to_string(), *name);
                            }
                        });
                        combo.response.labelled_by(label);
                    }
                    input => {
                        let (unit, width) = match input {
                            Input::Number { unit } => (*unit, NUMBER_WIDTH),
                            _ => ("", TEXT_WIDTH),
                        };
                        let field = TextEdit::singleline(text).id_salt("text").desired_width(width).ui(ui);
                        is_entered |= field.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter));
                        field.labelled_by(label);
                        if !unit.is_empty() {
                            ui.label(unit);
                        }
                    }
                }
            });
        }

        is_entered
    }

    fn show_octets(&mut self, ui: &mut Ui) -> bool {
        let label = ui.label(texts().send_octets).id;
        let field = TextEdit::singleline(&mut self.octets).id_salt("octets").hint_text("01").desired_width(TEXT_WIDTH);
        let field = field.ui(ui).labelled_by(label);

        // The length of a value does not tell how it is to be sent.
        let mut is_short = !self.is_long;
        ui.checkbox(&mut is_short, texts().send_short).on_hover_text(texts().send_short_help);
        self.is_long = !is_short;

        field.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter))
    }

    /// The value that is filled in, or what is wrong with it: nothing to be
    /// told as long as a field is empty.
    pub fn check(&self, group: Option<GroupAddress>, names: &Names) -> Result<Value, String> {
        let known = group.and_then(|group| names.data_type(group));
        let Some((_, format)) = known else { return self.check_octets() };

        self.check_parts(format)
    }

    fn check_parts(&self, format: &Format) -> Result<Value, String> {
        match format.encode(&self.entered) {
            Ok(EncodedValue::Short(value)) => Ok(Value::Short(value)),
            Ok(EncodedValue::Octets(octets)) => Ok(Value::Octets(octets)),
            Err(error) if self.entered.get(error.part).is_none_or(|text| text.trim().is_empty()) => Err(String::new()),
            Err(error) => {
                let text = describe(&error.problem);
                let inputs = format.inputs();
                let name = inputs.get(error.part).map(|part| part.name).unwrap_or_default();

                Err(if name.is_empty() { text } else { format!("{name}: {text}") })
            }
        }
    }

    fn check_octets(&self) -> Result<Value, String> {
        let digits: String = self.octets.chars().filter(|character| !character.is_whitespace()).collect();
        if digits.is_empty() {
            return Err(String::new());
        }

        let no_octets = || texts().send_no_octets.to_owned();
        if !digits.is_ascii() || !digits.len().is_multiple_of(2) {
            return Err(no_octets());
        }
        let octet = |at: usize| u8::from_str_radix(&digits[at..at + 2], 16);
        let octets = (0..digits.len()).step_by(2).map(octet).collect::<Result<Vec<_>, _>>().map_err(|_| no_octets())?;

        match octets[..] {
            _ if self.is_long => Ok(Value::Octets(octets)),
            [value @ 0..=MAX_SHORT] => Ok(Value::Short(value)),
            _ => Err(texts().send_not_short.to_owned()),
        }
    }
}

/// What a field starts with: the first of its choices, or nothing.
fn first_of(part: &InputPart<'_>) -> String {
    match &part.input {
        Input::Choice(choices) => choices.first().map(|(code, _)| code.to_string()).unwrap_or_default(),
        _ => String::new(),
    }
}

fn describe(problem: &EntryProblem) -> String {
    match problem {
        EntryProblem::NoNumber => texts().send_no_number.to_owned(),
        EntryProblem::OutOfRange { lowest, highest } => (texts().send_out_of_range)(lowest, highest),
        EntryProblem::TooLong { octets } => (texts().send_too_long)(*octets),
        EntryProblem::Character(character) => (texts().send_no_character)(*character),
        // One that was added since is said in the words of the library.
        other => other.to_string(),
    }
}
