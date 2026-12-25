//! The keys and passwords of the file, for the key store beside the project.
//!
//! Devices that are in use have these, so a key that is lost here has to be
//! replaced on every one of them. One that cannot be stored is therefore
//! reported by itself and does not stop the others.

use std::collections::BTreeMap;

use zweidraehte_ets_files::installation::Secret;
use zweidraehte_project::{
    KeyEpoch, KeyId, KeyKind, KeyOrigin, KeyScope, KeyStoreError, ProjectDeviceDraft, ProjectDraft, ProjectEvent,
    ProjectStore, SenderIdentity, encode_fdsk_label, format_serial,
};

use super::report::ImportNote;
use super::{Import, Placed, devices_mut};
use crate::ip::{MANAGEMENT, ip_side, tunnel_user};
use crate::{Error, Result};

const ORIGIN: KeyOrigin = KeyOrigin::Imported;

/// The highest number that a secured telegram can have.
const MAX_SEQUENCE: u64 = 0xffff_ffff_ffff;

impl Import<'_> {
    /// Store what devices share, and what each of them has. A key the file
    /// does not have is made by the next save.
    pub(super) fn store_keys(&mut self, draft: &mut ProjectDraft, store: ProjectStore) -> Result<()> {
        let mut writer = store.into_writer()?;
        // The number is of the last telegram that ETS had from the device, and
        // not of one that it sent. Whoever is loaded to receive from the device
        // is told it, to refuse older telegrams.
        let sent = devices_mut(draft).filter_map(|device| {
            let last = self.devices[&device.id].source.sequence_number?;
            // They have six octets, and more would be no number of a telegram.
            if !(1..MAX_SEQUENCE).contains(&last) {
                return None;
            }

            // Nobody can know a device with neither a serial number nor an
            // address again.
            match (device.serial, device.address) {
                (Some(serial), _) => {
                    Some(ProjectEvent::ObserveDeviceOutgoing { serial: format_serial(&serial), next: last + 1 })
                }
                (None, address) => Some(ProjectEvent::ObserveSender {
                    sender: SenderIdentity::UnmanagedAddress(address?.to_string()),
                    last_valid: last,
                }),
            }
        });
        let sent: Vec<_> = sent.collect();
        if !sent.is_empty() {
            writer.begin_mutation()?;
        }
        for event in sent {
            writer.record(event)?;
        }
        let mut keys = writer.keys_mut().ok_or(Error::KeysNotInitialized)?;
        let mut notes = Vec::new();
        let mut check = |owner: &str, stored: std::result::Result<(), KeyStoreError>| {
            if let Err(error) = stored {
                notes.push(ImportNote::KeySkipped { owner: owner.to_owned(), reason: error.to_string() });
            }
        };

        for source in &self.source.group_addresses {
            if let Some(key) = &source.key {
                let (net, address) = &self.nets[&source.id];
                let stored =
                    digits(key).and_then(|key| keys.put_group_key(net.as_str(), KeyEpoch(1), &key, ORIGIN, true));
                check(&address.to_string(), stored);
            }
        }
        if let Some(key) = &self.source.backbone_key {
            check("KNX/IP", digits(key).and_then(|key| keys.put_ip_backbone_key(&key, ORIGIN)));
        }
        if let Some(key) = self.source.bcu_key {
            check("BCU", keys.put_access_key(None, &format!("{key:08X}"), ORIGIN));
        }

        let mut certificates = BTreeMap::new();
        for certificate in &self.project.information.certificates {
            match certificate.key.key16() {
                Some(key) => {
                    certificates.insert(certificate.serial, encode_fdsk_label(certificate.serial, key));
                }
                None => check("FDSK", Err(no_key())),
            }
        }

        for device in devices_mut(draft) {
            let id = device.id.as_str();
            let placed = &self.devices[&device.id];

            // Where they differ the key was changed after the last download. The
            // device still has the loaded one, so that goes first and is then
            // replaced by the other.
            let source = placed.source;
            let loaded = source.loaded_tool_key.as_ref().filter(|_| source.tool_key.is_some());
            let tool_key = KeyId { scope: KeyScope::Device(id.to_owned()), kind: KeyKind::ToolKey };
            for key in loaded.into_iter().chain(&source.tool_key) {
                check(id, digits(key).and_then(|key| keys.enter(tool_key.clone(), None, &key, ORIGIN, true)));
            }
            if let Some(label) = device.serial.and_then(|serial| certificates.remove(&serial)) {
                check(id, keys.put_device_fdsk(id, &label, ORIGIN));
            }
            for (key, password) in passwords(device, placed) {
                check(id, keys.enter(key, None, password.expose(), ORIGIN, false));
            }
        }

        // The others are for devices that the project does not know yet.
        let labels: Vec<_> = certificates.into_values().collect();
        check("FDSK", keys.put_certificates(labels.iter().map(String::as_str), ORIGIN));

        self.report.notes.append(&mut notes);

        Ok(())
    }
}

/// The passwords of the KNX/IP services, each with its place in the key store.
///
/// A device can have some although it does not use them: nothing is secured, or
/// it is not commissioned securely. They are kept for the time when it is.
fn passwords<'s>(device: &ProjectDeviceDraft, placed: &Placed<'s>) -> Vec<(KeyId, &'s Secret)> {
    let source = placed.source;
    let interface = || device.id.as_str().to_owned();
    let user =
        |user_id| KeyId { scope: KeyScope::IpUser { interface: interface(), user_id }, kind: KeyKind::IpPasswordHash };
    let mut passwords = Vec::new();

    if let Some(code) = &source.authentication_code {
        let scope = KeyScope::IpInterface(interface());
        passwords.push((KeyId { scope, kind: KeyKind::DeviceAuthenticationCode }, code));
    }
    if let Some(password) = &source.management_password {
        passwords.push((user(MANAGEMENT), password));
    }

    let is_on_own = ip_side(placed.product.product(), placed.medium).is_none_or(|side| side.additional_addresses == 0);
    for interface in &source.interfaces {
        if let Some(password) = &interface.password
            && let Some(id) = tunnel_user(device.ip.as_ref(), interface.number, is_on_own)
        {
            passwords.push((user(id), password));
        }
    }

    passwords
}

fn digits(key: &Secret) -> std::result::Result<String, KeyStoreError> {
    key.key16().map(|key| key.iter().map(|octet| format!("{octet:02X}")).collect()).ok_or_else(no_key)
}

fn no_key() -> KeyStoreError {
    KeyStoreError::Malformed("this is no key of 16 octets".into())
}
