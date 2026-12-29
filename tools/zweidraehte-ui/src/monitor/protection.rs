//! Which telegrams are sent secured, and with which key.

use eframe::egui::{ComboBox, Ui};
use zweidraehte_client::{GroupAddress, IndividualAddress};
use zweidraehte_dissect::{Destination, Dissection, FieldValue, KeyName, Keys, KnownKey};
use zweidraehte_editor::monitor::KeyRing;
use zweidraehte_util::secret::SecretBytes;

use super::names::Names;
use crate::language::texts;

/// What is known about the security of the installation.
#[derive(Clone, Copy)]
pub struct Protection<'a> {
    pub names: &'a Names,
    pub keys: &'a KeyRing,
}

/// Whom a telegram is for, as far as its key depends on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Addressee {
    Group(GroupAddress),
    Device(IndividualAddress),
    /// With the serial number of the device that it is about, if it says so.
    Broadcast(Option<[u8; 6]>),
}

/// What the user wants for the telegram that is filled in.
#[derive(Clone, Default, PartialEq, Eq)]
pub enum Wish {
    /// To secure it if it has to be.
    #[default]
    Automatic,
    Plain,
    With(SecretBytes),
}

impl Addressee {
    /// `None` for a telegram that cannot be secured: one without an application
    /// service, one for the interface itself, and one that is secured already.
    pub fn of(dissection: &Dissection) -> Option<Self> {
        let has_service = dissection.fields().any(|field| field.key.as_str() == "apdu");
        if !has_service || dissection.summary.is_secured {
            return None;
        }

        match dissection.summary.destination? {
            Destination::Group(group) => Some(Self::Group(group)),
            Destination::Individual(device) => Some(Self::Device(device)),
            Destination::Broadcast | Destination::SystemBroadcast => {
                let serial = dissection.fields().find(|field| field.key.as_str() == "address.serial");

                Some(Self::Broadcast(serial.and_then(|field| match &field.value {
                    FieldValue::Octets(octets) => octets.as_slice().try_into().ok(),
                    _ => None,
                })))
            }
            _ => None,
        }
    }
}

impl<'a> Protection<'a> {
    pub fn is_secured(self, group: GroupAddress) -> bool {
        self.names.is_secured(group) || self.keys.is_secured(group)
    }

    /// The sequence numbers are those of the project.
    pub fn has_numbers(self) -> bool {
        self.names.source().is_some()
    }

    /// The keys that can be right, the likeliest one first.
    fn keys_for(self, addressee: Addressee) -> Vec<KnownKey<'a>> {
        match addressee {
            Addressee::Group(group) => self.keys.of_group(group),
            Addressee::Device(device) => self.keys.of_device(device),
            Addressee::Broadcast(Some(serial)) => self.keys.of_serial_number(serial),
            Addressee::Broadcast(None) => self.keys.of_all_devices(),
        }
    }

    /// The key that a value for `group` is secured with, or `None` if its
    /// devices take it as it is.
    ///
    /// # Errors
    ///
    /// It has to be secured and cannot be, for the reason that is returned.
    pub fn of_value(self, group: GroupAddress) -> Result<Option<SecretBytes>, &'static str> {
        if !self.is_secured(group) {
            return Ok(None);
        }

        let key = present(&self.keys_for(Addressee::Group(group))).ok_or(texts().send_no_key)?;
        if !self.has_numbers() {
            return Err(texts().send_no_numbers);
        }

        Ok(Some(key))
    }

    /// The key that `wish` results in. `is_expected` if the recipient ignores a
    /// telegram that is not secured.
    pub fn resolve(self, wish: &Wish, addressee: Addressee, is_expected: bool) -> Option<SecretBytes> {
        let keys = self.keys_for(addressee);

        match wish {
            Wish::Plain => None,
            // Another recipient has other keys.
            Wish::With(wanted) if keys.iter().any(|known| wanted.as_slice() == known.key) => Some(wanted.clone()),
            _ if is_expected => present(&keys),
            _ => None,
        }
    }

    /// Draw the choice of a key, of which `chosen` is the one in effect.
    /// Nothing is drawn where there is no key to choose.
    pub fn show_choice(self, ui: &mut Ui, wish: &mut Wish, addressee: Addressee, chosen: Option<&SecretBytes>) {
        let keys = self.keys_for(addressee);
        if keys.is_empty() {
            return;
        }

        let name = |known: &KnownKey<'_>| (texts().send_key)(&known.name);
        let is_chosen = |known: &KnownKey<'_>| chosen.is_some_and(|chosen| chosen.as_slice() == known.key);
        let shown = keys.iter().find(|known| is_chosen(known)).map_or_else(|| texts().send_plain.to_owned(), name);

        let label = ui.label(texts().security).id;
        let combo = ComboBox::from_id_salt("send security").selected_text(shown);
        let combo = combo.show_ui(ui, |ui| {
            if ui.selectable_label(chosen.is_none(), texts().send_plain).clicked() {
                *wish = Wish::Plain;
            }
            for (index, known) in keys.iter().enumerate() {
                // Two replaced keys have the same name.
                ui.push_id(index, |ui| {
                    if ui.selectable_label(is_chosen(known), name(known)).clicked() {
                        *wish = Wish::With(SecretBytes::from(*known.key));
                    }
                });
            }
        });
        combo.response.labelled_by(label);
    }
}

/// The first key that is in use. One that was replaced is only in devices that
/// have not been loaded since, which the user has to know.
fn present(keys: &[KnownKey<'_>]) -> Option<SecretBytes> {
    let is_present = |known: &&KnownKey<'_>| {
        let KeyName { is_replaced, .. } = known.name;

        !is_replaced
    };

    keys.iter().find(is_present).map(|known| SecretBytes::from(*known.key))
}
