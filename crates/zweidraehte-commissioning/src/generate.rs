//! Generate the secrets a project asks for and nobody hands it.
//!
//! A secure net needs a group key, an IP Secure device needs its Device
//! Authentication Code and user passwords, and a KNX/IP line that routes
//! securely needs the backbone key. None of them comes from a product or a
//! device label: the tool creating the project makes them up. The
//! editor generates them on every save and the loader on `generate-keys`,
//! both through [`generate_missing_keys`], so that a project written by
//! hand ends up with the same kinds of keys as one written in the editor.

use std::collections::BTreeSet;
use std::num::NonZeroU8;

use zweidraehte_client::security::Keyring;
use zweidraehte_project::{AuthoredProject, IpServiceSecurity, KeyStoreError, NetSecurityPolicy, ProjectKeys};

/// Generate the group keys, IP Secure passwords and backbone key `project`
/// needs and `keys` does not hold yet. Return how many secrets were
/// generated.
///
/// What `keyring` holds is left out. Those secrets belong to devices
/// another tool has already loaded; `import-keyring` takes them over, and a
/// key generated here beside one would contradict it on that import.
pub fn generate_missing_keys(
    keys: &mut ProjectKeys<'_>,
    project: &AuthoredProject,
    keyring: Option<&Keyring>,
) -> Result<usize, KeyStoreError> {
    let groups = group_keys_to_generate(project, keyring);
    let passwords = ip_secure_passwords_to_generate(project, keyring);
    let backbone = if backbone_key_to_generate(project, keyring) { keys.materialize_ip_backbone_key()? } else { 0 };

    Ok(keys.materialize_group_keys(groups)? + keys.materialize_ip_secure_passwords(passwords)? + backbone)
}

/// Whether `project` needs a secret that [`generate_missing_keys`] would make
/// up in a store without any keys.
pub fn needs_generated_keys(project: &AuthoredProject, keyring: Option<&Keyring>) -> bool {
    backbone_key_to_generate(project, keyring)
        || !group_keys_to_generate(project, keyring).is_empty()
        || !ip_secure_passwords_to_generate(project, keyring).is_empty()
}

/// Whether the project needs a backbone key the keyring does not bring: an
/// active IP Secure device on a KNX/IP line that routes securely.
///
/// The project holds one backbone key, not one per line. A keyring holds
/// one too, and where it has one that key is the backbone's: the routers
/// another tool has loaded already use it.
fn backbone_key_to_generate(project: &AuthoredProject, keyring: Option<&Keyring>) -> bool {
    let routes_securely = project.devices.values().filter(|device| device.active).any(|device| {
        device
            .ip
            .as_ref()
            .and_then(|ip| ip.security.as_ref())
            .is_some_and(|security| security.routing == IpServiceSecurity::Secure)
    });
    let imported = keyring.and_then(|keyring| keyring.backbone.as_ref()).and_then(|backbone| backbone.key()).is_some();

    routes_securely && !imported
}

/// The nets whose effective security needs a group key, leaving out those
/// whose group address the keyring has a key for.
fn group_keys_to_generate(project: &AuthoredProject, keyring: Option<&Keyring>) -> Vec<String> {
    let imported: BTreeSet<u16> =
        keyring.map_or_else(BTreeSet::new, |keyring| keyring.group_keys().map(|(address, _)| address).collect());

    project
        .nets
        .values()
        .filter(|net| {
            matches!(
                project.effective_net_security(&net.id),
                Some(NetSecurityPolicy::Authentication | NetSecurityPolicy::AuthenticationConfidentiality)
            )
        })
        .filter(|net| !imported.contains(&u16::from_be_bytes(net.address.0)))
        .map(|net| net.id.to_string())
        .collect()
}

/// The IP Secure password users of each device that needs them, leaving
/// out the devices the keyring has IP Secure credentials for.
fn ip_secure_passwords_to_generate(
    project: &AuthoredProject,
    keyring: Option<&Keyring>,
) -> Vec<(String, Vec<NonZeroU8>)> {
    let imported = |address: zweidraehte_client::IndividualAddress| {
        keyring.is_some_and(|keyring| {
            keyring.interfaces.iter().any(|interface| interface.host == Some(address))
                || keyring.devices.iter().any(|device| {
                    device.individual_address == address
                        && (device.management_password().is_some() || device.authentication().is_some())
                })
        })
    };

    project
        .ip_secure_password_users()
        .into_iter()
        .filter(|(id, _)| !project.devices[id].address.is_some_and(imported))
        .map(|(id, users)| (id.to_string(), users))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_effectively_secure_nets_get_a_group_key() {
        let project = AuthoredProject::parse(
            "ga plain = 1/0/1\n\
             ga automatic_secure = 1/0/2\n\
             ga auth = 1/0/3\n\
             ga confidential = 1/0/4\n\
             ga automatic_mixed = 1/0/5\n\
             ga automatic_external = 1/0/6\n\
             net plain : 1.001 { security plain }\n\
             net automatic_secure : 1.001 { security automatic }\n\
             net auth : 1.001 { security authentication }\n\
             net confidential : 1.001 { security authentication_confidentiality }\n\
             net automatic_mixed : 1.001 { security automatic }\n\
             net automatic_external : 1.001 { security automatic }\n\
             external_sender legacy { address 1.1.250 data_secure disabled on automatic_external }\n\
             area 1 bench { line 1 main { medium tp1\n\
               device secure { product package:\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" catalog_item \"secure\" address 1.1.1 data_secure enabled object 0 { on automatic_secure } object 1 { on automatic_mixed } object 2 { on automatic_external } }\n\
               device legacy { product package:\"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" catalog_item \"legacy\" address 1.1.2 object 0 { on automatic_mixed } }\n\
               device parked { active false product package:\"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\" catalog_item \"parked\" address 1.1.3 object 0 { on automatic_secure } }\n\
             } }\n",
        )
        .expect("project parses");

        // A plain net needs no key, and an automatic one only where every
        // participant is secure.
        assert_eq!(group_keys_to_generate(&project, None), ["auth", "automatic_secure", "confidential"]);

        // A net whose key a keyring holds is left to that keyring's import.
        let confidential = u16::from_be_bytes(
            project.nets[&zweidraehte_project::NetId::new("confidential").expect("literal is an identifier")].address.0,
        );
        let keyring = Keyring::new("Bench".into(), "test".into(), "2026-12-15T00:00:00Z".into())
            .with_group_keys([(confidential, [0x55; 16])].into());

        assert_eq!(group_keys_to_generate(&project, Some(&keyring)), ["auth", "automatic_secure"]);
    }

    /// A backbone key is needed where an IP Secure device routes on a line
    /// that secures routing, and not where the line routes plainly or a
    /// keyring brings the key.
    #[test]
    fn a_secure_routing_line_gets_a_backbone_key() {
        let project = |routing: &str| {
            AuthoredProject::parse(format!(
                "area 1 bench {{ line 0 main {{ medium ip domain \"224.0.23.12\" project_installation_id 1.0 {routing} \
                 device router {{ product package:\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" \
                 catalog_item \"router\" address 1.0.1 data_secure enabled ip_assignment dhcp multicast_ttl 16 \
                 friendly_name \"Router\" ip_device_management secure ip_tunnelling plain ip_password_user 1 }} }} }}"
            ))
            .expect("project parses")
        };

        assert!(backbone_key_to_generate(&project("ip_routing secure"), None));
        assert!(!backbone_key_to_generate(&project("ip_routing plain"), None));
        assert!(!backbone_key_to_generate(&project(""), None), "a line routes plainly unless it says");

        let keyring = Keyring::new("Bench".into(), "test".into(), "2026-12-15T00:00:00Z".into())
            .with_backbone(zweidraehte_ets_files::keyring::KeyringBackbone::new(None, None).with_key([0x33; 16]));
        assert!(!backbone_key_to_generate(&project("ip_routing secure"), Some(&keyring)));
    }
}
