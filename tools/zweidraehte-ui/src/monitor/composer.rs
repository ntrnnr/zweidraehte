//! What is filled in to send any telegram, in the expert mode.
//!
//! The services and their fields are those of [`FORMS`]. Nothing here knows
//! one of them, so a new one shows up by itself.

use eframe::egui::{
    Button, ComboBox, Label, PopupCloseBehavior, Response, RichText, Sense, TextEdit, Ui, UiBuilder, Widget, vec2,
};
use zweidraehte_client::{GroupAddress, IndividualAddress};
use zweidraehte_dissect::Dissection;
use zweidraehte_dissect::compose::{
    CommunicationMode, ComposeError, Draft, Envelope, FORMS, Form, FormGroup, Input, InputKind, InputValue, Lengths,
    Recipient,
};
use zweidraehte_editor::monitor::{Frame as Telegram, SendRequest};
use zweidraehte_proto::messages::knx::Priority;

use super::fields::{FieldLayout, Fields, frame_octets};
use super::names::Names;
use super::protection::{Addressee, Protection, Wish};
use crate::contents::priority_label;
use crate::icons;
use crate::language::texts;
use crate::picker::{Line, Look, Picker};
use crate::theme::Palette;
use crate::widgets::name_button;

const PICKER_WIDTH: f32 = 260.0;
const LIST_WIDTH: f32 = 420.0;
const ADDRESS_WIDTH: f32 = 70.0;
const NUMBER_WIDTH: f32 = 70.0;
const OCTETS_WIDTH: f32 = 220.0;
/// Of a whole message, which has some more octets than a value.
const MESSAGE_WIDTH: f32 = 460.0;
const FIELDS_HEIGHT: f32 = 190.0;

/// How many services the list repeats at its top.
const RECENT: usize = 6;

/// Far more than any interface takes.
const LONGEST_MESSAGE: usize = 512;

/// The message codes of an `L_Data` service (03/06/03 §4.1.3).
const L_DATA_REQ: u8 = 0x11;
const L_DATA_IND: u8 = 0x29;
const L_DATA_CON: u8 = 0x2E;

const ANY_MODE: &[CommunicationMode] = &[
    CommunicationMode::Individual,
    CommunicationMode::Connected,
    CommunicationMode::Group,
    CommunicationMode::Broadcast,
    CommunicationMode::SystemBroadcast,
];

/// What the bar is for.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub enum Kind {
    /// The value of a group address, by its data type. This is not for the
    /// composer, but for the form that there is without the expert mode.
    #[default]
    GroupValue,
    Service(&'static Form),
    /// The octets of any service, known or not.
    Apdu,
    /// A whole cEMI message.
    Message,
}

pub struct Composer {
    kind: Kind,
    /// The last one first.
    recent: Vec<Kind>,
    picker: Picker,

    /// The address stays when another service is chosen, as long as that is for
    /// the same kind of recipient.
    to: String,
    from: String,
    mode: CommunicationMode,
    sequence: String,
    priority: Priority,
    hop_count: u8,
    /// A text for each input of the form, or the octets of what has no form.
    entered: Vec<String>,

    /// It was a secured telegram that this was filled in from.
    was_secured: bool,
    security: Wish,
    /// Whom it is for, if it can be secured. It stays while the form has a
    /// mistake, so that the choice does not come and go with every digit.
    addressee: Option<Addressee>,
    /// There is a key in the octets.
    has_secret: bool,
    reveals_secrets: bool,

    composed: Option<Composed>,
    shows_fields: bool,
    layout: FieldLayout,
    /// What the list is to be narrowed to, as chosen in the fields.
    wanted: Option<String>,
}

/// A message as it will be sent.
struct Composed {
    octets: Vec<u8>,
    names_revision: u64,
    /// The user has given it a source.
    has_source: bool,
    /// The octets as text, without keys.
    shown: String,
    fields: Fields,
}

impl Default for Composer {
    fn default() -> Self {
        let mode = CommunicationMode::Individual;
        let envelope = Envelope::new(mode);

        Self {
            kind: Kind::default(),
            recent: Vec::new(),
            picker: Picker::default(),
            to: String::new(),
            from: String::new(),
            mode,
            sequence: "0".to_owned(),
            priority: envelope.priority,
            hop_count: envelope.hop_count,
            entered: Vec::new(),
            was_secured: false,
            security: Wish::default(),
            addressee: None,
            has_secret: false,
            reveals_secrets: false,
            composed: None,
            shows_fields: false,
            // What is of interest is the service, and there is little room.
            layout: FieldLayout::folding(&["cemi", "ldata"]),
            wanted: None,
        }
    }
}

impl Kind {
    fn modes(self) -> &'static [CommunicationMode] {
        match self {
            Self::GroupValue | Self::Message => &[],
            Self::Service(form) => form.modes,
            Self::Apdu => ANY_MODE,
        }
    }

    fn name(self) -> String {
        match self {
            Self::GroupValue => texts().send_group_value.to_owned(),
            Self::Service(Form { service, variant: Some(variant), .. }) => format!("{service} ({variant})"),
            Self::Service(form) => form.service.to_owned(),
            Self::Apdu => texts().send_apdu.to_owned(),
            Self::Message => texts().send_message.to_owned(),
        }
    }

    fn line(self) -> Line<Self> {
        Line::Choice { key: self, text: self.name(), detail: String::new() }
    }
}

// ================================================================================
// Choosing and filling in
// ================================================================================

impl Composer {
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// Start with an empty form for `kind`.
    pub fn choose(&mut self, kind: Kind) {
        self.kind = kind;
        self.entered = match kind {
            Kind::GroupValue => Vec::new(),
            Kind::Service(form) => {
                let draft = Draft::new(form);
                draft.inputs().map(|(input, value)| input.kind.show(value)).collect()
            }
            Kind::Apdu | Kind::Message => vec![String::new()],
        };
        self.was_secured = false;
        self.security = Wish::default();
        self.addressee = None;
        self.has_secret = false;
        self.reveals_secrets = false;
        self.composed = None;

        if let Some(&usual) = kind.modes().first()
            && !kind.modes().contains(&self.mode)
        {
            self.set_mode(usual);
        }
    }

    fn set_mode(&mut self, mode: CommunicationMode) {
        let is_for_group = |mode| mode == CommunicationMode::Group;
        if is_for_group(self.mode) != is_for_group(mode) {
            self.to.clear();
        }
        self.mode = mode;
        self.priority = Envelope::new(mode).priority;
    }

    /// Fill in a telegram that was seen. Returns false, and changes nothing, if
    /// it cannot be sent once more.
    ///
    /// It gets our own address as its source. Whoever wants to pass for another
    /// device has to say so.
    pub fn fill(&mut self, dissection: &Dissection, names: &Names) -> bool {
        if let Some(draft) = Draft::of(dissection) {
            self.choose(Kind::Service(draft.form));
            self.entered = draft.inputs().map(|(input, value)| input.kind.show(value)).collect();

            if !draft.form.is_local() {
                let envelope = &draft.envelope;
                self.mode = envelope.recipient.mode();
                self.priority = envelope.priority;
                self.hop_count = envelope.hop_count;
                self.to = match envelope.recipient {
                    Recipient::Group(address) => address.to_string(),
                    recipient => recipient.device().map(|address| address.to_string()).unwrap_or_default(),
                };
                if let Recipient::Connected { sequence, .. } = envelope.recipient {
                    self.sequence = sequence.to_string();
                }
            }
        } else if let Some(request) = as_request(dissection) {
            self.choose(Kind::Message);
            self.entered = vec![InputKind::Octets(ANY_LENGTH).show(&InputValue::Octets(request))];
        } else {
            return false;
        }
        self.from.clear();
        self.was_secured = dissection.summary.is_secured;
        // What is a key has to be known before anything is drawn.
        self.update(self.compose().ok(), names);

        true
    }

    /// Whether [`fill`](Self::fill) can do something with it.
    pub fn takes(dissection: &Dissection) -> bool {
        Draft::of(dissection).is_some() || as_request(dissection).is_some()
    }

    /// The message that is filled in, or what is wrong with it. That is empty
    /// where nobody has entered anything yet.
    fn compose(&self) -> Result<Vec<u8>, String> {
        let first = self.entered.first().map(String::as_str).unwrap_or_default();

        match self.kind {
            Kind::GroupValue => Err(String::new()),
            Kind::Message => read_octets(first),
            Kind::Apdu => {
                // The other bits of the first octet come from the recipient.
                const APCI_IN_TPCI: u8 = 0x03;

                let envelope = self.envelope()?;
                let apdu = read_octets(first)?;
                if apdu.first().is_some_and(|octet| octet & !APCI_IN_TPCI != 0) {
                    return Err(texts().send_apdu_start.to_owned());
                }

                envelope.message(&apdu).ok_or_else(|| texts().send_frame_too_long.to_owned())
            }
            Kind::Service(form) => {
                let mut draft = Draft::new(form);
                if !form.is_local() {
                    draft.envelope = self.envelope()?;
                }

                for ((input, value), entered) in draft.values_mut().zip(&self.entered) {
                    *value = input
                        .kind
                        .read(entered)
                        .map_err(|problem| format!("{}: {}", input.label, (texts().send_input_problem)(&problem)))?;
                }

                draft.message().map_err(|error| match error {
                    ComposeError::Input { index, problem } => {
                        format!("{}: {}", form.inputs[index].label, (texts().send_input_problem)(&problem))
                    }
                    ComposeError::TooLong => texts().send_frame_too_long.to_owned(),
                    // One that was added since is not to go unnoticed.
                    other => format!("{other:?}"),
                })
            }
        }
    }

    fn envelope(&self) -> Result<Envelope, String> {
        let no_device = || match self.to.trim() {
            "" => String::new(),
            _ => texts().send_no_device.to_owned(),
        };
        let device = || self.to.trim().parse::<IndividualAddress>().map_err(|_| no_device());

        let recipient = match self.mode {
            CommunicationMode::Group => Recipient::Group(self.group().ok_or_else(|| match self.to.trim() {
                "" => String::new(),
                _ => texts().send_no_address.to_owned(),
            })?),
            CommunicationMode::Broadcast => Recipient::Broadcast,
            CommunicationMode::SystemBroadcast => Recipient::SystemBroadcast,
            CommunicationMode::Connected => Recipient::Connected { address: device()?, sequence: self.sequence()? },
            _ => Recipient::Individual(device()?),
        };

        let mut envelope = Envelope::new(self.mode);
        envelope.recipient = recipient;
        envelope.priority = self.priority;
        envelope.hop_count = self.hop_count;
        if !self.from.trim().is_empty() {
            envelope.source = self.from.trim().parse().map_err(|_| texts().send_no_device.to_owned())?;
        }

        Ok(envelope)
    }

    /// The group address it is for. 0/0/0 is that of a broadcast.
    fn group(&self) -> Option<GroupAddress> {
        self.to.trim().parse::<GroupAddress>().ok().filter(|group| group.0 != [0, 0])
    }

    /// The number of a data telegram. That of a control telegram is a field of
    /// its form.
    fn sequence(&self) -> Result<u8, String> {
        const HIGHEST: u8 = 15;

        if !self.has_sequence() {
            return Ok(0);
        }
        let sequence = self.sequence.trim().parse().ok().filter(|sequence| *sequence <= HIGHEST);

        sequence.ok_or_else(|| {
            format!("{}: {}", texts().send_sequence, (texts().send_out_of_range)("0", &HIGHEST.to_string()))
        })
    }

    fn has_sequence(&self) -> bool {
        let is_control = matches!(self.kind, Kind::Service(form) if form.group == FormGroup::Transport);

        self.mode == CommunicationMode::Connected && !is_control
    }

    /// Dissect what will be sent, if it is another message than before.
    fn update(&mut self, octets: Option<Vec<u8>>, names: &Names) {
        let Some(octets) = octets else {
            // Whether there is a key in it stays as it was. It must not show
            // up because one of its digits is missing.
            self.composed = None;
            return;
        };
        let names_revision = names.revision();
        if self.composed.as_ref().is_some_and(|old| old.octets == octets && old.names_revision == names_revision) {
            return;
        }

        let dissection = names.dissect(&Telegram::own(octets.clone(), None), None);
        self.has_secret = dissection.fields().any(|field| field.is_secret);
        self.addressee = Addressee::of(&dissection);
        let has_source = dissection.summary.source.is_some_and(|source| source.0 != [0, 0]);
        let shown = frame_octets(&dissection);
        self.composed = Some(Composed { octets, names_revision, has_source, shown, fields: Fields::new(dissection) });
    }

    /// Whether the text of an input is a key. The data of a property is one if
    /// the property is, which only the dissection knows.
    fn is_secret(&self, input: &Input) -> bool {
        input.is_secret || (self.has_secret && matches!(input.kind, InputKind::Octets(_)))
    }

    /// The expression that was asked for in the fields since the last call.
    pub fn take_wanted(&mut self) -> Option<String> {
        self.wanted.take()
    }
}

const ANY_LENGTH: Lengths = Lengths::Between(1, LONGEST_MESSAGE);

pub(super) fn read_octets(text: &str) -> Result<Vec<u8>, String> {
    if text.trim().is_empty() {
        return Err(String::new());
    }

    match InputKind::Octets(ANY_LENGTH).read(text) {
        Ok(InputValue::Octets(octets)) => Ok(octets),
        Ok(_) => unreachable!("octets are read as octets"),
        Err(problem) => Err((texts().send_input_problem)(&problem)),
    }
}

/// The octets of a telegram that no form results in, as a request. That is
/// possible only for one that came as `L_Data`, and not for a raw frame.
fn as_request(dissection: &Dissection) -> Option<Vec<u8>> {
    // Nothing would hide a key in the field for the octets.
    if dissection.fields().any(|field| field.is_secret) {
        return None;
    }

    let [L_DATA_REQ | L_DATA_IND | L_DATA_CON, added, rest @ ..] = &*dissection.sources.first()?.octets else {
        return None;
    };
    // What the interface added is about how the telegram was received.
    let telegram = rest.get(usize::from(*added)..)?;
    let mut request = [&[L_DATA_REQ, 0], telegram].concat();
    // Our own address, as for all others.
    request.get_mut(4..6)?.fill(0);

    Some(request)
}

// ================================================================================
// Drawing
// ================================================================================

impl Composer {
    /// Draw the field to choose a service with.
    pub fn show_picker(&mut self, ui: &mut Ui) {
        let label = ui.label(texts().monitor_service).id;
        let name = self.kind.name();
        let look = Look { text: &name, hint: texts().send_search, note: None, list_width: LIST_WIDTH };
        let recent = &self.recent;

        let picked = ui
            .allocate_ui(vec2(PICKER_WIDTH, ui.spacing().interact_size.y), |ui| {
                self.picker.show(ui, label, &look, Some(&self.kind), |search| lines(search, recent))
            })
            .inner;
        if let Some(kind) = picked {
            self.choose(kind);
            ui.ctx().request_repaint();
        }
    }

    /// Draw the form for what was chosen. Returns what to send.
    pub fn show(&mut self, ui: &mut Ui, protection: Protection<'_>, can_send: bool) -> Option<SendRequest> {
        let names = protection.names;
        ui.horizontal_wrapped(|ui| self.show_envelope(ui, names));
        ui.horizontal_wrapped(|ui| self.show_inputs(ui));

        let composed = self.compose();
        let problem = composed.as_ref().err().cloned();
        self.update(composed.ok(), names);

        let palette = Palette::from_ui(ui);
        let is_to_secured = matches!(self.addressee, Some(Addressee::Group(group)) if protection.is_secured(group));
        let is_expected = self.was_secured || is_to_secured;
        let resolve =
            |wish: &Wish| self.addressee.and_then(|addressee| protection.resolve(wish, addressee, is_expected));
        let mut key = resolve(&self.security);
        if let Some(addressee) = self.addressee {
            let mut wish = self.security.clone();
            ui.horizontal_wrapped(|ui| protection.show_choice(ui, &mut wish, addressee, key.as_ref()));
            if wish != self.security {
                key = resolve(&wish);
                self.security = wish;
            }
        }

        let has_source = self.composed.as_ref().is_some_and(|composed| composed.has_source);
        let refusal = match key {
            Some(_) if !protection.has_numbers() => Some(texts().send_no_numbers),
            Some(_) if has_source => Some(texts().send_only_from_us),
            _ => None,
        };
        let warning = match key {
            Some(_) => refusal,
            None if is_to_secured => Some(texts().send_plain_to_secured),
            None => self.was_secured.then_some(texts().send_was_secured),
        };
        if let Some(warning) = warning {
            ui.add(Label::new(RichText::new(warning).color(palette.warning)).wrap());
        } else if is_to_secured {
            ui.add(Label::new(RichText::new(texts().send_will_be_secured).color(palette.text_weak)).wrap());
        }
        let can_send = can_send && refusal.is_none();

        let is_clicked = ui
            .horizontal_wrapped(|ui| {
                let is_clicked =
                    ui.add_enabled(can_send && self.composed.is_some(), Button::new(texts().send)).clicked();

                let fields = Button::new(texts().send_fields).selected(self.shows_fields);
                if ui.add(fields).on_hover_text(texts().send_fields_help).clicked() {
                    self.shows_fields = !self.shows_fields;
                }
                match (&self.composed, problem) {
                    // They are beside the fields as well.
                    (Some(_), _) if self.shows_fields => {}
                    (Some(composed), _) => {
                        ui.add(Label::new(RichText::new(&composed.shown).monospace().color(palette.text_weak)).wrap());
                    }
                    (None, Some(problem)) if !problem.is_empty() => {
                        ui.colored_label(palette.warning, problem);
                    }
                    _ => {}
                }

                is_clicked
            })
            .inner;

        if self.shows_fields
            && let Some(composed) = &mut self.composed
        {
            let size = vec2(ui.available_width(), FIELDS_HEIGHT);
            let (area, _) = ui.allocate_exact_size(size, Sense::hover());
            let builder = UiBuilder::new().max_rect(area).id_salt("message to send");
            ui.scope_builder(builder, |ui| {
                ui.set_clip_rect(area.intersect(ui.clip_rect()));
                self.wanted = composed.fields.show(ui, &mut self.layout, names);
            });
        }

        let message = self.composed.as_ref().filter(|_| is_clicked).map(|composed| composed.octets.clone());
        if message.is_some() {
            self.recent.retain(|kind| *kind != self.kind);
            self.recent.insert(0, self.kind);
            self.recent.truncate(RECENT);
        }

        message.map(|message| match key {
            Some(key) => SendRequest::Secured { message, key },
            None => SendRequest::Message(message),
        })
    }

    fn show_envelope(&mut self, ui: &mut Ui, names: &Names) {
        let modes = self.kind.modes();
        if modes.is_empty() {
            return;
        }

        if modes.len() > 1 {
            let mut mode = self.mode;
            let combo = ComboBox::from_id_salt("send mode").selected_text((texts().send_mode)(mode));
            let combo = combo.show_ui(ui, |ui| {
                for &choice in modes {
                    ui.selectable_value(&mut mode, choice, (texts().send_mode)(choice));
                }
            });
            name_button(combo.response, texts().send_mode_name);
            if mode != self.mode {
                self.set_mode(mode);
            }
        } else {
            ui.label((texts().send_mode)(self.mode));
        }

        let (hint, name) = match self.mode {
            CommunicationMode::Broadcast | CommunicationMode::SystemBroadcast => ("", None),
            CommunicationMode::Group => ("1/2/3", self.group().and_then(|group| names.group_name(group))),
            _ => ("1.1.5", self.to.trim().parse().ok().and_then(|device| names.device_name(device))),
        };
        if !hint.is_empty() {
            text_field(ui, texts().send_to, "send to", &mut self.to, hint, ADDRESS_WIDTH);
            if let Some(name) = name {
                ui.label(name);
            }
        }
        if self.has_sequence() {
            text_field(ui, texts().send_sequence, "send sequence", &mut self.sequence, "0", 30.0);
        }

        let label = ui.label(texts().priority).id;
        let shown = |priority: Priority| priority_label(&priority.to_string());
        let combo = ComboBox::from_id_salt("send priority").width(70.0).selected_text(shown(self.priority));
        let combo = combo.show_ui(ui, |ui| {
            for priority in [Priority::System, Priority::Alarm, Priority::High, Priority::Low] {
                ui.selectable_value(&mut self.priority, priority, shown(priority));
            }
        });
        combo.response.labelled_by(label);

        let label = ui.label(texts().send_hop_count).id;
        let combo = ComboBox::from_id_salt("send hops").width(40.0).selected_text(self.hop_count.to_string());
        let combo = combo.show_ui(ui, |ui| {
            for hop_count in 0..=7 {
                ui.selectable_value(&mut self.hop_count, hop_count, hop_count.to_string());
            }
        });
        combo.response.labelled_by(label).on_hover_text(texts().send_hop_count_help);

        let own = texts().send_own_address;
        let from = text_field(ui, texts().send_from, "send from", &mut self.from, own, ADDRESS_WIDTH);
        from.on_hover_text(texts().send_from_help);
    }

    fn show_inputs(&mut self, ui: &mut Ui) {
        let form = match self.kind {
            Kind::GroupValue => return,
            Kind::Service(form) => form,
            Kind::Apdu | Kind::Message => {
                let (hint, help) = match self.kind {
                    Kind::Apdu => ("03 00", texts().send_apdu_help),
                    _ => ("11 00 BC E0 00 00 0A 03 01 00 81", texts().send_message_help),
                };
                let octets = &mut self.entered[0];
                text_field(ui, texts().send_octets_of, "send octets", octets, hint, MESSAGE_WIDTH).on_hover_text(help);
                return;
            }
        };

        for (index, input) in form.inputs.iter().enumerate() {
            let is_hidden = self.is_secret(input) && !self.reveals_secrets;
            let text = &mut self.entered[index];

            ui.push_id(index, |ui| {
                if let InputKind::Choice(choices) = input.kind {
                    show_choice(ui, input, choices, text);
                    return;
                }

                let label = ui.label(input.label).id;
                let width = match input.kind {
                    InputKind::Octets(_) | InputKind::Groups { .. } => OCTETS_WIDTH,
                    _ => NUMBER_WIDTH,
                };
                let field = TextEdit::singleline(text).id_salt("input").password(is_hidden).desired_width(width);
                field.ui(ui).labelled_by(label);
            });
        }

        if form.inputs.iter().any(|input| self.is_secret(input)) {
            let (icon, text) = match self.reveals_secrets {
                true => (icons::HIDE, texts().monitor_hide_keys),
                false => (icons::REVEAL, texts().monitor_show_keys),
            };
            if ui.button(format!("{icon} {text}")).clicked() {
                self.reveals_secrets = !self.reveals_secrets;
            }
        }
    }
}

pub(super) fn text_field(ui: &mut Ui, name: &str, id: &str, text: &mut String, hint: &str, width: f32) -> Response {
    let label = ui.label(name).id;

    TextEdit::singleline(text).id_salt(id).hint_text(hint).desired_width(width).ui(ui).labelled_by(label)
}

/// A list of the values that have a name, with a field for all others where
/// there can be some.
fn show_choice(ui: &mut Ui, input: &Input, choices: &[(u64, &str)], text: &mut String) {
    let label = ui.label(input.label).id;
    let chosen = choices.iter().find(|(code, _)| code.to_string() == *text);
    let shown = chosen.map_or(text.as_str(), |(_, name)| name).to_owned();
    let has_others = input.kind.max().is_some_and(|max| max >= choices.len() as u64);

    let combo = ComboBox::from_id_salt("choice")
        .selected_text(shown)
        // A click into the field is not to close the list.
        .close_behavior(PopupCloseBehavior::CloseOnClickOutside);
    let combo = combo.show_ui(ui, |ui| {
        for (code, name) in choices {
            if ui.selectable_value(text, code.to_string(), *name).clicked() {
                ui.close();
            }
        }
        if has_others {
            ui.horizontal(|ui| text_field(ui, texts().send_other_value, "other", text, "", NUMBER_WIDTH));
        }
    });
    combo.response.labelled_by(label);
}

/// The services that go with `search`: those that have all its words in their
/// name or in that of their group.
fn lines(search: &str, recent: &[Kind]) -> Vec<Line<Kind>> {
    let words: Vec<String> = search.split_whitespace().map(str::to_lowercase).collect();
    let fits = |kind: Kind, group: &str| {
        let name = format!("{} {group}", kind.name()).to_lowercase();
        words.iter().all(|word| name.contains(word))
    };
    let mut lines = Vec::new();
    let mut section = |heading: &str, kinds: Vec<Kind>| {
        if !kinds.is_empty() {
            lines.push(Line::Heading(heading.to_owned()));
            lines.extend(kinds.into_iter().map(Kind::line));
        }
    };

    let heading = texts().send_general;
    let general = [Kind::GroupValue, Kind::Apdu, Kind::Message];
    if words.is_empty() {
        section(texts().send_recent, recent.to_vec());
    }
    section(heading, general.into_iter().filter(|kind| fits(*kind, heading)).collect());

    let mut groups: Vec<FormGroup> = Vec::new();
    for form in FORMS {
        if !groups.contains(&form.group) {
            groups.push(form.group);
        }
    }
    for group in groups {
        let heading = (texts().send_form_group)(group);
        let kinds = FORMS.iter().filter(|form| form.group == group).map(Kind::Service);
        section(heading, kinds.filter(|kind| fits(*kind, heading)).collect());
    }

    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::language::{Language, set_language};
    use crate::theme::{DEFAULT_COLOUR, install};
    use egui_kittest::Harness;
    use zweidraehte_dissect::{Medium, dissect_cemi};
    use zweidraehte_editor::monitor::KeyRing;

    fn all() -> impl Iterator<Item = Kind> {
        FORMS.iter().map(Kind::Service).chain([Kind::Apdu, Kind::Message])
    }

    /// Something that each input takes.
    fn fill_in(composer: &mut Composer) {
        composer.to = if composer.mode == CommunicationMode::Group { "1/2/3" } else { "1.1.5" }.to_owned();

        match composer.kind {
            Kind::GroupValue => {}
            Kind::Apdu => composer.entered = vec!["03 00".to_owned()],
            Kind::Message => composer.entered = vec!["11 00 B0 60 00 00 11 05 01 03 00".to_owned()],
            Kind::Service(form) => {
                for (input, entered) in form.inputs.iter().zip(&mut composer.entered) {
                    if let InputKind::Octets(lengths) = input.kind {
                        let len = (0..).find(|len| lengths.contains(*len)).expect("some length is allowed");
                        *entered = "2A ".repeat(len);
                    }
                }
            }
        }
    }

    #[test]
    fn every_service_can_be_drawn_and_sent() {
        let drawn = |ui: &mut Ui, composer: &mut Composer| {
            composer.show_picker(ui);
            let (names, keys) = (Names::default(), KeyRing::default());
            composer.show(ui, Protection { names: &names, keys: &keys }, true);
        };
        let composer = Composer { shows_fields: true, ..Composer::default() };
        let mut harness = Harness::builder()
            .with_context_setup(|context| install(context, DEFAULT_COLOUR))
            .build_ui_state(drawn, composer);

        for language in Language::ALL {
            set_language(language);

            for kind in all() {
                // First without anything, and then with a telegram.
                harness.state_mut().choose(kind);
                harness.step();
                fill_in(harness.state_mut());
                harness.step();

                let composer = harness.state();
                let composed = composer.composed.as_ref();
                let composed = composed.unwrap_or_else(|| panic!("{kind:?}: {:?}", composer.compose()));
                assert!(!composed.shown.is_empty());
            }
        }
        set_language(Language::English);
    }

    #[test]
    fn a_service_is_found_by_any_words_of_its_name() {
        let found = |search: &str| -> Vec<String> {
            let lines = lines(search, &[Kind::Apdu]).into_iter();
            lines.filter_map(|line| if let Line::Choice { text, .. } = line { Some(text) } else { None }).collect()
        };

        assert_eq!(found("read descriptor"), ["A_DeviceDescriptor_Read"]);
        assert!(found("coupler").contains(&"A_RouterMemory_Read".to_owned()));
        assert_eq!(found("no such thing"), Vec::<String>::new());

        // What was sent last is repeated at the top, but not in a search.
        let everything = found("");
        assert_eq!(everything.len(), 1 + 3 + FORMS.len());
        assert_eq!(everything[0], Kind::Apdu.name());
        assert_eq!(found("cemi"), [Kind::Message.name()]);
    }

    fn dissected(octets: &[u8]) -> Dissection {
        dissect_cemi(octets, Medium::Tp1)
    }

    #[test]
    fn a_seen_telegram_is_filled_in_with_our_own_address() {
        let mut composer = Composer::default();

        // `A_PropertyValue_Read` from 1.1.5 to 1.1.9, in a connection.
        let seen = [0x29, 0x00, 0xB0, 0x50, 0x11, 0x05, 0x11, 0x09, 0x05, 0x4F, 0xD5, 0x00, 0x36, 0x10, 0x01];
        assert!(composer.fill(&dissected(&seen), &Names::default()));
        assert!(matches!(composer.kind, Kind::Service(form) if form.service == "A_PropertyValue_Read"));
        let mut expected = seen;
        expected[0] = 0x11;
        expected[4..6].fill(0);
        assert_eq!(composer.compose(), Ok(expected.to_vec()));

        // A service that has no form, with a time stamp of the interface.
        let unknown = [0x29, 0x04, 0x04, 0x02, 0x12, 0x34, 0xB0, 0x60, 0x11, 0x05, 0x11, 0x09, 0x02, 0x03, 0xFF, 0x01];
        assert!(composer.fill(&dissected(&unknown), &Names::default()));
        assert_eq!(composer.kind, Kind::Message);
        let expected = [0x11, 0x00, 0xB0, 0x60, 0x00, 0x00, 0x11, 0x09, 0x02, 0x03, 0xFF, 0x01];
        assert_eq!(composer.compose(), Ok(expected.to_vec()));

        // A raw frame of bus monitor mode cannot be sent as it is, and what
        // was filled in before stays.
        let acknowledge = [0x2B, 0x03, 0x03, 0x01, 0x00, 0xCC];
        assert!(!composer.fill(&dissected(&acknowledge), &Names::default()));
        assert_eq!(composer.kind, Kind::Message);
    }

    /// The tool key as the data of a property. Only the dissection knows that
    /// it is one.
    #[test]
    fn a_key_stays_hidden_while_it_is_edited() {
        let key = [0x47; 16];
        let head = [0x29, 0x00, 0x30, 0x60, 0x11, 0x05, 0x11, 0x09, 0x19];
        let write = [0x01, 0xCE, 0x00, 0x11, 0x00, 0x10, 0x38, 0x01, 0x00, 0x01];
        let mut composer = Composer::default();
        assert!(composer.fill(&dissected(&[&head[..], &write, &key].concat()), &Names::default()));

        let is_hidden = |composer: &Composer| {
            let Kind::Service(form) = composer.kind else { panic!("the service has a form") };
            composer.is_secret(form.inputs.last().expect("it has data"))
        };
        assert!(is_hidden(&composer));
        assert!(composer.composed.as_ref().is_some_and(|composed| !composed.shown.contains("47 47")));

        // Also with a digit less, which is no telegram at all.
        composer.entered.last_mut().expect("it has data").pop();
        composer.update(composer.compose().ok(), &Names::default());
        assert!(composer.composed.is_none() && is_hidden(&composer));

        // Another service has no key.
        composer.choose(Kind::Apdu);
        assert!(!composer.has_secret);
    }

    #[test]
    fn mistakes_are_named() {
        let mut composer = Composer::default();
        composer.choose(Kind::Apdu);
        assert_eq!(composer.compose(), Err(String::new()), "nobody has entered anything yet");

        composer.to = "1/2/3".to_owned();
        assert_eq!(composer.compose(), Err(texts().send_no_device.to_owned()));
        composer.to = "1.1.5".to_owned();
        for (octets, problem) in [("43 00", texts().send_apdu_start), ("0", "no hexadecimal octets")] {
            composer.entered = vec![octets.to_owned()];
            assert_eq!(composer.compose(), Err(problem.to_owned()));
        }

        composer.entered = vec!["03 00".to_owned()];
        composer.set_mode(CommunicationMode::Connected);
        assert_eq!(composer.to, "1.1.5", "it is still for a device");
        composer.sequence = "16".to_owned();
        assert_eq!(composer.compose(), Err("Sequence number: Not between 0 and 15".to_owned()));

        composer.set_mode(CommunicationMode::Group);
        assert_eq!((composer.to.as_str(), composer.priority), ("", Priority::Low));
    }
}
