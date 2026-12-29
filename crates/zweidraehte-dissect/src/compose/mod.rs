//! Puts telegrams together from the values of their fields: the way back from
//! a [`Dissection`].
//!
//! A [`Form`] says which values a service needs, and [`FORMS`] has one for each
//! service, so that a front end draws all of them without knowing any. A
//! [`Draft`] is a form that is filled in. The values have the keys that the
//! dissection has for them, which is how a telegram that was seen becomes a
//! draft again.
//!
//! ```
//! use zweidraehte_dissect::compose::{Draft, FORMS, InputValue, Recipient};
//! use zweidraehte_dissect::{Medium, dissect_cemi};
//! use zweidraehte_proto::address::IndividualAddress;
//!
//! // Switches the programming mode of 1.1.5 on.
//! let form = FORMS.iter().find(|form| form.service == "A_PropertyValue_Write").expect("the service has a form");
//! let mut draft = Draft::new(form);
//! draft.set("property.id", InputValue::Number(54));
//! draft.set("property.data", InputValue::Octets(vec![0x01]));
//! draft.envelope.recipient = Recipient::Individual(IndividualAddress::new(1, 1, 5));
//!
//! let message = draft.message().expect("all values are there");
//! assert_eq!(dissect_cemi(&message, Medium::Tp1).summary.service, "A_PropertyValue_Write");
//! ```

mod envelope;
mod forms;
mod input;

use std::fmt;

use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::messages::knx::{Tpci, offsets};

pub use envelope::{CommunicationMode, Envelope, MAX_TPDU_LEN, Recipient};
pub use forms::FORMS;
pub use input::{Input, InputKind, InputProblem, InputValue, Lengths};

use crate::field::{BitRange, Dissection, Field, FieldKey, FieldValue};
use crate::finding::Severity;
use forms::Filled;

// ================================================================================
// Forms
// ================================================================================

/// How to put a service together.
#[derive(Debug)]
#[non_exhaustive]
pub struct Form {
    /// The name of the service, as [`Summary::service`](crate::Summary::service)
    /// has it.
    pub service: &'static str,
    /// What this form is for, if the service has several.
    pub variant: Option<&'static str>,
    pub group: FormGroup,
    /// How the service can be sent (03/03/07 Table 1), the usual way first. It
    /// is empty for a message to the interface, which has no recipient.
    pub modes: &'static [CommunicationMode],
    pub inputs: &'static [Input],
    body: Body,
}

/// What a [`Form`] results in.
#[derive(Debug, Clone, Copy)]
enum Body {
    /// A service of the application layer, as a telegram in the internal format
    /// that has only its APDU.
    Apdu(fn(&Filled<'_>) -> Vec<u8>),
    /// A control telegram of the transport layer.
    Control(fn(&Filled<'_>) -> Tpci),
    /// A whole cEMI message, for the interface itself.
    Message(fn(&Filled<'_>) -> Vec<u8>),
}

/// Where a list of services has a [`Form`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FormGroup {
    Group,
    Transport,
    Device,
    Memory,
    Property,
    FunctionProperty,
    NetworkParameter,
    IndividualAddress,
    DomainAddress,
    Coupler,
    Interface,
}

impl Form {
    /// Whether the message is for the interface itself, and not for the bus.
    pub fn is_local(&self) -> bool {
        matches!(self.body, Body::Message(_))
    }
}

// ================================================================================
// Drafts
// ================================================================================

/// A telegram that is being put together.
#[derive(Clone, PartialEq)]
pub struct Draft {
    pub form: &'static Form,
    /// Has no meaning if the form is [for the interface](Form::is_local).
    pub envelope: Envelope,
    values: Vec<InputValue>,
}

/// Why there is no telegram yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ComposeError {
    /// The value of the input with this index.
    Input { index: usize, problem: InputProblem },
    /// The telegram would be longer than an extended frame can be.
    TooLong,
}

impl PartialEq for Form {
    /// There is one of each, in [`FORMS`].
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

/// Without the values that are secret.
impl fmt::Debug for Draft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let values = self.inputs().map(|(input, value)| {
            let value = if input.is_secret { "•••".to_owned() } else { input.kind.show(value) };
            (input.key.as_str(), value)
        });

        f.debug_struct("Draft")
            .field("service", &self.form.service)
            .field("variant", &self.form.variant)
            .field("envelope", &self.envelope)
            .field("values", &values.collect::<Vec<_>>())
            .finish()
    }
}

impl Draft {
    pub fn new(form: &'static Form) -> Self {
        Self {
            form,
            envelope: Envelope::new(form.modes.first().copied().unwrap_or(CommunicationMode::Individual)),
            values: form.inputs.iter().map(Input::default_value).collect(),
        }
    }

    /// The inputs of the form, each with its value.
    pub fn inputs(&self) -> impl ExactSizeIterator<Item = (&'static Input, &InputValue)> {
        self.form.inputs.iter().zip(&self.values)
    }

    pub fn values_mut(&mut self) -> impl ExactSizeIterator<Item = (&'static Input, &mut InputValue)> {
        self.form.inputs.iter().zip(&mut self.values)
    }

    /// Sets the value with the key `key`, and returns whether the form has it.
    pub fn set(&mut self, key: &str, value: InputValue) -> bool {
        let found = self.values_mut().find(|(input, _)| input.key.as_str() == key);
        let is_there = found.is_some();
        if let Some((_, place)) = found {
            *place = value;
        }

        is_there
    }

    /// The cEMI message to send: an `L_Data.req`, or the request to the
    /// interface.
    ///
    /// # Errors
    ///
    /// Names the first value that cannot go into it.
    pub fn message(&self) -> Result<Vec<u8>, ComposeError> {
        for (index, (input, value)) in self.inputs().enumerate() {
            let check = input.kind.check(value).and_then(|()| self.check_length(input, value));
            check.map_err(|problem| ComposeError::Input { index, problem })?;
        }
        let filled = Filled::new(self.form.inputs, &self.values);

        match self.form.body {
            Body::Message(write) => Ok(write(&filled)),
            Body::Control(control) => self.envelope.control_message(control(&filled)).ok_or(ComposeError::TooLong),
            Body::Apdu(write) => {
                self.envelope.message(&write(&filled)[offsets::MSG_APCI..]).ok_or(ComposeError::TooLong)
            }
        }
    }

    /// Whether the octets of an input are as many as those of the other one
    /// that belongs to it.
    fn check_length(&self, input: &Input, value: &InputValue) -> Result<(), InputProblem> {
        let other = self.inputs().find(|(other, _)| Some(other.key.as_str()) == input.as_long_as);

        match (value, other) {
            (InputValue::Octets(octets), Some((_, InputValue::Octets(other)))) if octets.len() != other.len() => {
                Err(InputProblem::WrongLength { lengths: Lengths::exactly(other.len()) })
            }
            _ => Ok(()),
        }
    }

    /// The draft that results in the telegram that was seen, to send it once
    /// more or changed.
    ///
    /// Of a telegram of Data Secure that was opened, it is the one that was in
    /// it. There is none for a frame that no form results in, as one that is
    /// damaged or has more octets than its service. Nothing is lost silently
    /// that way.
    pub fn of(dissection: &Dissection) -> Option<Self> {
        if dissection.findings.iter().any(|finding| finding.kind.severity() == Severity::Error) {
            return None;
        }
        let seen = Seen::new(dissection)?;
        let envelope = Envelope::of(dissection);

        FORMS.iter().filter(|form| form.service == seen.service).find_map(|form| {
            let envelope = match form.body {
                Body::Message(_) => Envelope::new(CommunicationMode::Individual),
                Body::Apdu(_) => envelope.clone()?,
                Body::Control(_) => envelope.clone()?.of_connection(),
            };
            let draft = Self { form, envelope, values: seen.values(form.inputs)? };

            // The form fits only if everything in the telegram comes from it.
            let message = draft.message().ok()?;
            seen.is_same(&message, form).then_some(draft)
        })
    }
}

/// The part of a dissection that a form is responsible for.
struct Seen<'a> {
    service: &'a str,
    field: &'a Field,
    at: BitRange,
    octets: &'a [u8],
}

impl<'a> Seen<'a> {
    fn new(dissection: &'a Dissection) -> Option<Self> {
        let fields = || dissection.layers.iter().flat_map(Field::descendants);
        let find = |key: &str| fields().filter(|field| field.key.as_str() == key).last();

        // What was decrypted comes last, so this is the innermost service.
        let field = find("apdu").or_else(|| find("tpci")).or_else(|| find("cemi"))?;
        let FieldValue::Text(service) = &field.value else { return None };
        let at = field.at?;
        // No form has anything behind a control telegram.
        if find("tpci.surplus").is_some() {
            return None;
        }

        Some(Self { service, field, at, octets: &dissection.sources.get(at.source)?.octets })
    }

    /// The values of the inputs, from where their fields are.
    fn values(&self, inputs: &[Input]) -> Option<Vec<InputValue>> {
        const APCI_BITS: usize = 10;

        // Behind the last field that was found. Data that are shown as what
        // they mean start there.
        let mut end = self.at.start + APCI_BITS;

        inputs
            .iter()
            .enumerate()
            .map(|(index, input)| {
                let mut found = self.positions(input).peekable();

                if found.peek().is_some() {
                    let mut value: Option<InputValue> = None;
                    for at in found {
                        end = at.end();
                        let next = input.kind.value_at(self.octets, at);
                        match (&mut value, next) {
                            (Some(InputValue::Groups(all)), InputValue::Groups(more)) => all.extend(more),
                            (value, next) => {
                                value.get_or_insert(next);
                            }
                        }
                    }
                    return value;
                }

                match input.kind {
                    InputKind::Groups { .. } => Some(InputValue::Groups(Vec::new())),
                    // The dissection reads on where it knows more about the data
                    // than that they are octets, as it does for a load control.
                    // There can also be none.
                    InputKind::Octets(_) if index + 1 == inputs.len() => {
                        Some(InputValue::Octets(self.octets[end.div_ceil(8)..self.at.end().div_ceil(8)].to_vec()))
                    }
                    _ => None,
                }
            })
            .collect()
    }

    fn positions(&self, input: &Input) -> impl Iterator<Item = BitRange> {
        let (key, bits): (FieldKey, _) = (input.key, input.kind.field_bits());

        self.field
            .descendants()
            .filter(move |field| field.key == key)
            .filter_map(|field| field.at)
            .filter(move |at| bits.contains(&at.len))
    }

    /// Whether `message` has the same service with the same data. What is
    /// around it can differ: the telegram was perhaps no request.
    fn is_same(&self, message: &[u8], form: &Form) -> bool {
        /// Of a message without additional information.
        const TPDU: usize = 9;
        const APCI_IN_TPCI: u8 = 0x03;

        match form.body {
            Body::Message(_) => self.octets == message,
            Body::Control(_) => self.octets[self.at.octets()] == message[TPDU..],
            Body::Apdu(_) => match (&self.octets[self.at.octets()], &message[TPDU..]) {
                ([first, rest @ ..], [composed_first, composed_rest @ ..]) => {
                    first & APCI_IN_TPCI == composed_first & APCI_IN_TPCI && rest == composed_rest
                }
                _ => false,
            },
        }
    }
}

/// Nobody: an interface puts its own address in its place.
const NO_SOURCE: IndividualAddress = IndividualAddress([0, 0]);
