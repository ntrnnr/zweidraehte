//! The keys and passwords of the file, for the key store beside the project.
//!
//! Devices that are in use have these, so a key that is lost here has to be
//! replaced on every one of them. One that cannot be stored is therefore
//! reported by itself and does not stop the others.

use std::collections::BTreeMap;

use zweidraehte_ets_files::installation::Secret;
use zweidraehte_project::{
    IpServiceSecurity, KeyEpoch, KeyId, KeyKind, KeyOrigin, KeyScope, KeyStoreError, ProjectDeviceDraft, ProjectDraft,
    ProjectStore, encode_fdsk_label,
};

use super::report::ImportNote;
use super::{Import, Placed, devices_mut, lines};
use crate::ip::ip_side;
use crate::{Error, Result};

const ORIGIN: KeyOrigin = KeyOrigin::Imported;

impl Import<'_> {
    /// Store what devices share, and what each of them has. A key the file
    /// does not have is made by the next save.
    pub(super) fn store_keys(&mut self, draft: &mut ProjectDraft, store: ProjectStore) -> Result<()> {
        let mut writer = store.into_writer()?;
        // The devices refuse a telegram with a number that they have seen from
        // this tool, so the numbers go on where ETS was.
        let devices = lines(self.source).flat_map(|(_, line)| &line.segments).flat_map(|segment| &segment.devices);
        // They have six octets, and more would be no number of a telegram.
        let numbers = devices.filter_map(|device| device.sequence_number).filter(|number| *number < 0xffff_ffff_ffff);
        if let Some(last) = numbers.max() {
            writer.begin_mutation()?;
            writer.advance_client_sequence(last + 1)?;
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

            if let Some(key) = &placed.source.tool_key {
                check(id, digits(key).and_then(|key| keys.put_device_tool_key(id, &key, ORIGIN)));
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

/// The passwords of the services that are secured, each with its place in the
/// key store.
fn passwords<'s>(device: &ProjectDeviceDraft, placed: &Placed<'s>) -> Vec<(KeyId, &'s Secret)> {
    let source = placed.source;
    let Some(ip) = &device.ip else { return Vec::new() };
    let Some(security) = ip.security.as_ref().filter(|_| !ip.password_users.is_empty()) else { return Vec::new() };

    let interface = || device.id.as_str().to_owned();
    let user =
        |user_id| KeyId { scope: KeyScope::IpUser { interface: interface(), user_id }, kind: KeyKind::IpPasswordHash };
    let mut passwords = Vec::new();

    if let Some(code) = &source.authentication_code {
        let scope = KeyScope::IpInterface(interface());
        passwords.push((KeyId { scope, kind: KeyKind::DeviceAuthenticationCode }, code));
    }
    if let (Some(password), Some(management)) = (&source.management_password, ip.password_users.first()) {
        passwords.push((user(*management), password));
    }
    if security.tunnelling == IpServiceSecurity::Secure {
        // The file numbers the tunnels from 1, and the project the addresses
        // they have. The first address is the device's own, which is a tunnel
        // only where the device takes no others.
        let is_on_own =
            ip_side(placed.product.product(), placed.medium).is_none_or(|side| side.additional_addresses == 0);
        for binding in &security.tunnelling_users {
            let number = binding.address_index + u8::from(is_on_own);
            let tunnel = source.interfaces.iter().find(|interface| interface.number == number);
            if let Some(password) = tunnel.and_then(|tunnel| tunnel.password.as_ref()) {
                passwords.push((user(binding.user_id), password));
            }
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
