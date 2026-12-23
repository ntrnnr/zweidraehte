//! What Data Secure protects in a project, and what an edit does to that.
//!
//! A net whose policy is `automatic` follows the devices on it, so an edit
//! of one device can open or secure nets that others use as well. An editor
//! asks [`AuthoredProject::security_effect`] before it makes such an edit.

use std::collections::{BTreeMap, BTreeSet};

use zweidraehte_proto::address::GroupAddress;

use super::AuthoredProject;
use crate::{DataSecureMode, NetId, NetSecurityPolicy, ProjectDeviceId};

/// An edit that can change what is protected.
///
/// Exhaustive by design: these are the inputs of the policies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityEdit<'a> {
    /// Link an object with these group addresses and no others. One that the
    /// project does not have becomes an automatic net.
    Links { device: &'a ProjectDeviceId, object: u16, addresses: &'a [GroupAddress] },
    /// Switch the Data Secure of a device on or off.
    DataSecure { device: &'a ProjectDeviceId, mode: DataSecureMode },
    /// Give a net another policy.
    Policy { net: &'a NetId, policy: NetSecurityPolicy },
}

/// What a [`SecurityEdit`], or a step from one state of a project to another,
/// does. What is wrong already is not listed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SecurityEffect {
    /// Nets that would no longer be secured, but still be in use. One that
    /// the edit itself gives another policy is not listed: whoever chooses to
    /// have no protection knows that there is none.
    pub opened: BTreeSet<GroupAddress>,
    /// Nets in use that would be secured from then on, with the same
    /// exception.
    pub secured: BTreeSet<GroupAddress>,
    /// Objects whose nets would no longer agree on one protection. A device
    /// has one setting for each object, so such a project is refused.
    pub mixed: BTreeSet<(ProjectDeviceId, u16)>,
    /// Devices without Data Secure that would be on a net whose policy
    /// demands it, which is refused as well.
    pub unprotected: BTreeSet<(ProjectDeviceId, GroupAddress)>,
    /// Automatic nets that would have to be made plain together with the
    /// edit for `mixed` to be empty. One of them can bring in the next,
    /// through an object that has both. Empty as well where that does not
    /// help, because a policy demands security.
    ///
    /// This is something to offer, and no part of what `automatic` means:
    /// protection is not given up without asking.
    pub to_open: BTreeSet<GroupAddress>,
}

impl AuthoredProject {
    /// Resolve one net's authored security policy against the complete active
    /// topology.
    ///
    /// `Automatic` protects the net only when it has at least one participant
    /// and every active managed or declared external participant uses Data
    /// Secure. The result is therefore always an executable policy and never
    /// depends on whether an old group key happens to exist in the key store.
    pub fn effective_net_security(&self, net_id: &NetId) -> Option<NetSecurityPolicy> {
        let net = self.nets.get(net_id)?;

        let devices = self.devices.values().filter(|device| device.active).filter(|device| {
            let mut memberships = device.objects.values().flat_map(|object| &object.memberships);
            memberships.any(|membership| &membership.net == net_id)
        });
        let senders = self.external_senders.values().filter(|sender| sender.nets.contains(net_id));
        let participants = devices
            .map(|device| device.data_secure.is_enabled())
            .chain(senders.map(|sender| sender.data_secure.is_enabled()));

        Some(resolve(net.security, participants))
    }

    /// What `edit` would do to the protection of the nets and the objects on
    /// them. Nothing is changed.
    pub fn security_effect(&self, edit: &SecurityEdit<'_>) -> SecurityEffect {
        let before = Protection::of(self);
        let mut after = before.clone();
        after.apply(self, edit);

        let mut effect = SecurityEffect::between(&before, &after);

        if let SecurityEdit::Policy { net, .. } = edit
            && let Some(net) = self.nets.get(*net)
            && after.policy(&net.address) != NetSecurityPolicy::Automatic
        {
            effect.opened.remove(&net.address);
            effect.secured.remove(&net.address);
        }
        effect.to_open = after.opened_for_agreement(&before.mixed(&before.resolved()));

        effect
    }

    /// What has become of the protection since the project was `before`, for
    /// a step that is no single edit, such as undo. `to_open` stays empty.
    pub fn security_change_since(&self, before: &Self) -> SecurityEffect {
        SecurityEffect::between(&Protection::of(before), &Protection::of(self))
    }
}

impl SecurityEffect {
    fn between(before: &Protection, after: &Protection) -> Self {
        let (old_nets, new_nets) = (before.resolved(), after.resolved());
        let mut effect = Self::default();

        for (address, new) in &new_nets {
            // A net that nobody used was secured by nobody and open to
            // nobody.
            let Some(old) = old_nets.get(address) else { continue };

            match (*old == NetSecurityPolicy::Plain, *new == NetSecurityPolicy::Plain) {
                (false, true) => _ = effect.opened.insert(*address),
                (true, false) => _ = effect.secured.insert(*address),
                _ => {}
            }
        }

        let was_mixed = before.mixed(&old_nets);
        effect.mixed = after.mixed(&new_nets).difference(&was_mixed).cloned().collect();
        effect.unprotected = after.unprotected().difference(&before.unprotected()).cloned().collect();

        effect
    }
}

/// What `policy` comes to on a net, given of each participant whether it
/// uses Data Secure.
fn resolve(policy: NetSecurityPolicy, participants: impl IntoIterator<Item = bool>) -> NetSecurityPolicy {
    if policy != NetSecurityPolicy::Automatic {
        return policy;
    }

    let mut participants = participants.into_iter().peekable();
    let is_used = participants.peek().is_some();

    if is_used && participants.all(|is_secured| is_secured) {
        NetSecurityPolicy::AuthenticationConfidentiality
    } else {
        NetSecurityPolicy::Plain
    }
}

/// As much of a project as decides what is protected. An edit can be tried
/// on it without writing and parsing the whole project.
#[derive(Clone)]
struct Protection {
    policies: BTreeMap<GroupAddress, NetSecurityPolicy>,
    devices: BTreeMap<ProjectDeviceId, Device>,
    /// Whether the sender uses Data Secure, and what it sends to.
    external_senders: Vec<(bool, BTreeSet<GroupAddress>)>,
}

#[derive(Clone)]
struct Device {
    is_active: bool,
    is_secured: bool,
    objects: BTreeMap<u16, BTreeSet<GroupAddress>>,
}

impl Protection {
    fn of(project: &AuthoredProject) -> Self {
        let address = |net: &NetId| project.nets.get(net).map(|net| net.address);

        let devices = project.devices.values().map(|device| {
            let objects = device.objects.values().map(|object| {
                let nets = object.memberships.iter().filter_map(|membership| address(&membership.net));
                (object.com_object, nets.collect())
            });
            let objects = objects.collect();

            (device.id.clone(), Device {
                is_active: device.active,
                is_secured: device.data_secure.is_enabled(),
                objects,
            })
        });
        let senders = project
            .external_senders
            .values()
            .map(|sender| (sender.data_secure.is_enabled(), sender.nets.iter().filter_map(address).collect()));

        Self {
            policies: project.nets.values().map(|net| (net.address, net.security)).collect(),
            devices: devices.collect(),
            external_senders: senders.collect(),
        }
    }

    fn apply(&mut self, project: &AuthoredProject, edit: &SecurityEdit<'_>) {
        match *edit {
            SecurityEdit::Links { device, object, addresses } => {
                if let Some(device) = self.devices.get_mut(device) {
                    device.objects.insert(object, addresses.iter().copied().collect());
                }
            }
            SecurityEdit::DataSecure { device, mode } => {
                if let Some(device) = self.devices.get_mut(device) {
                    device.is_secured = mode.is_enabled();
                }
            }
            SecurityEdit::Policy { net, policy } => {
                if let Some(net) = project.nets.get(net) {
                    self.policies.insert(net.address, policy);
                }
            }
        }
    }

    /// The authored policy; that of a new net where there is none yet.
    fn policy(&self, address: &GroupAddress) -> NetSecurityPolicy {
        self.policies.get(address).copied().unwrap_or_default()
    }

    /// What the policy of each net in use comes to.
    fn resolved(&self) -> BTreeMap<GroupAddress, NetSecurityPolicy> {
        let mut participants: BTreeMap<GroupAddress, Vec<bool>> = BTreeMap::new();

        for device in self.devices.values().filter(|device| device.is_active) {
            for address in device.objects.values().flatten() {
                participants.entry(*address).or_default().push(device.is_secured);
            }
        }
        for (is_secured, addresses) in &self.external_senders {
            for address in addresses {
                participants.entry(*address).or_default().push(*is_secured);
            }
        }

        participants
            .into_iter()
            .map(|(address, participants)| (address, resolve(self.policy(&address), participants)))
            .collect()
    }

    /// The objects on nets that do not agree on one protection.
    fn mixed(&self, resolved: &BTreeMap<GroupAddress, NetSecurityPolicy>) -> BTreeSet<(ProjectDeviceId, u16)> {
        let is_mixed = |device: &Device, addresses: &BTreeSet<GroupAddress>| {
            // A device that is left out has no part in what an automatic net
            // comes to, and may fit once it is taken in again.
            let policies: BTreeSet<_> = addresses
                .iter()
                .filter_map(|address| match self.policy(address) {
                    NetSecurityPolicy::Automatic if !device.is_active => None,
                    NetSecurityPolicy::Automatic => resolved.get(address).copied(),
                    policy => Some(policy),
                })
                .collect();

            policies.len() > 1
        };

        self.devices
            .iter()
            .flat_map(|(id, device)| {
                device.objects.iter().map(move |(number, addresses)| (id, device, number, addresses))
            })
            .filter(|(_, device, _, addresses)| is_mixed(device, addresses))
            .map(|(id, _, number, _)| (id.clone(), *number))
            .collect()
    }

    /// The nets to make plain for no object to be mixed but those that were;
    /// see [`SecurityEffect::to_open`].
    fn opened_for_agreement(mut self, was_mixed: &BTreeSet<(ProjectDeviceId, u16)>) -> BTreeSet<GroupAddress> {
        let mut opened = BTreeSet::new();

        // Every round opens a net or is the last one: an object is only mixed
        // with a secured net, which is automatic or cannot be opened at all.
        loop {
            let resolved = self.resolved();
            let mixed = self.mixed(&resolved);
            let mut added = Vec::new();

            for (device, number) in mixed.difference(was_mixed) {
                for address in &self.devices[device].objects[number] {
                    match self.policy(address) {
                        NetSecurityPolicy::Plain => {}
                        NetSecurityPolicy::Automatic => {
                            if resolved.get(address) != Some(&NetSecurityPolicy::Plain) {
                                added.push(*address);
                            }
                        }
                        NetSecurityPolicy::Authentication | NetSecurityPolicy::AuthenticationConfidentiality => {
                            return BTreeSet::new();
                        }
                    }
                }
            }
            if added.is_empty() {
                return opened;
            }

            self.policies.extend(added.iter().map(|address| (*address, NetSecurityPolicy::Plain)));
            opened.extend(added);
        }
    }

    fn unprotected(&self) -> BTreeSet<(ProjectDeviceId, GroupAddress)> {
        let demands_security = |address: &GroupAddress| {
            matches!(
                self.policy(address),
                NetSecurityPolicy::Authentication | NetSecurityPolicy::AuthenticationConfidentiality
            )
        };

        self.devices
            .iter()
            .filter(|(_, device)| device.is_active && !device.is_secured)
            .flat_map(|(id, device)| device.objects.values().flatten().map(move |address| (id.clone(), *address)))
            .filter(|(_, address)| demands_security(address))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two devices with Data Secure and one without. `hall` is automatic and
    /// secured, `porch` automatic and open, `door` has to be secured, and
    /// `attic` is on nothing.
    fn house() -> AuthoredProject {
        let device = |id: &str, number: u8, mode: &str, body: &str| {
            format!(
                "device {id} {{ product package:\"sha256:{}\" catalog_item \"M-00FA_H-1_P-1_CI-1\" \
                 address 1.1.{number} data_secure {mode} {body} }}\n",
                "1".repeat(64)
            )
        };
        let nets = "ga hall = 1/0/1\nnet hall { security automatic }\n\
                    ga porch = 1/0/2\nnet porch { security automatic }\n\
                    ga door = 1/0/3\nnet door { security authentication_confidentiality }\n\
                    ga attic = 1/0/4\nnet attic { security automatic }\n";

        let source = [
            nets.to_owned(),
            "area 1 house { line 1 main { medium tp1\n".into(),
            device("button", 1, "enabled", "object 0 { on hall } object 1 { on porch }"),
            device("actuator", 2, "enabled", "object 0 { on hall also on door } object 1 { on door }"),
            device("clock", 3, "disabled", "object 0 { on porch }"),
            "} }\n".into(),
        ];

        AuthoredProject::parse(source.concat()).expect("the fixture is a project")
    }

    fn id(name: &str) -> ProjectDeviceId {
        name.parse().expect("test identifier")
    }

    fn address(number: u8) -> GroupAddress {
        GroupAddress::from_three_level(1, 0, number)
    }

    fn links(device: &str, object: u16, numbers: &[u8]) -> SecurityEffect {
        let addresses: Vec<_> = numbers.iter().copied().map(address).collect();

        house().security_effect(&SecurityEdit::Links { device: &id(device), object, addresses: &addresses })
    }

    #[test]
    fn both_ways_to_resolve_a_net_agree() {
        let project = house();
        let resolved = Protection::of(&project).resolved();

        for net in project.nets.values() {
            let effective = project.effective_net_security(&net.id).expect("the net is there");
            let of_unused = resolve(net.security, []);
            assert_eq!(resolved.get(&net.address).copied().unwrap_or(of_unused), effective, "{}", net.id);
        }
    }

    #[test]
    fn an_unsecured_device_opens_an_automatic_net() {
        let effect = links("clock", 1, &[1]);
        assert_eq!(effect.opened, BTreeSet::from([address(1)]));
        // The actuator has the net on one object with a secured one.
        assert_eq!(effect.mixed, BTreeSet::from([(id("actuator"), 0)]));

        // A secured one does not, and an unused net had nothing to lose.
        assert_eq!(links("button", 2, &[1]), SecurityEffect::default());
        assert_eq!(links("clock", 1, &[4]), SecurityEffect::default());
    }

    #[test]
    fn a_net_is_secured_once_the_last_unsecured_device_leaves_it() {
        let effect = links("clock", 0, &[]);
        assert_eq!(effect, SecurityEffect { secured: BTreeSet::from([address(2)]), ..SecurityEffect::default() });
    }

    #[test]
    fn an_object_needs_one_protection_for_all_its_nets() {
        let of_button = BTreeSet::from([(id("button"), 0)]);

        assert_eq!(links("button", 0, &[1, 2]).mixed, of_button);
        assert_eq!(links("button", 0, &[1, 3]).mixed, BTreeSet::new());
        // A net made for the link is secured, as the device is.
        assert_eq!(links("button", 0, &[1, 9]).mixed, BTreeSet::new());
        assert_eq!(links("button", 0, &[2, 9]).mixed, of_button);
        assert_eq!(links("clock", 0, &[2, 9]).mixed, BTreeSet::new());
    }

    #[test]
    fn a_net_that_has_to_be_secured_refuses_an_unsecured_device() {
        let effect = links("clock", 1, &[3]);
        assert_eq!(effect.unprotected, BTreeSet::from([(id("clock"), address(3))]));
        assert!(effect.opened.is_empty(), "its policy does not follow the devices");
    }

    #[test]
    fn data_secure_and_policies_change_nets_as_well() {
        let project = house();

        let off = SecurityEdit::DataSecure { device: &id("actuator"), mode: DataSecureMode::Disabled };
        let effect = project.security_effect(&off);
        assert_eq!(effect.opened, BTreeSet::from([address(1)]));
        assert_eq!(effect.unprotected, BTreeSet::from([(id("actuator"), address(3))]));

        let hall = "hall".parse().expect("test identifier");
        let effect = project.security_effect(&SecurityEdit::Policy { net: &hall, policy: NetSecurityPolicy::Plain });
        assert!(effect.opened.is_empty());
        assert_eq!(effect.mixed, BTreeSet::from([(id("actuator"), 0)]));
    }

    #[test]
    fn nets_that_have_to_follow_are_named() {
        // The hall is in the way of the porch, which is open already.
        assert_eq!(links("button", 0, &[1, 2]).to_open, BTreeSet::new(), "the actuator has the hall with the door");

        let source = house().source().replace("security authentication_confidentiality", "security automatic");
        let project = AuthoredProject::parse(source).expect("the fixture is a project");
        let effect = |device: &str, object, numbers: &[u8]| {
            let addresses: Vec<_> = numbers.iter().copied().map(address).collect();
            project.security_effect(&SecurityEdit::Links { device: &id(device), object, addresses: &addresses })
        };

        // The door follows the hall, since one object has both.
        let followed = effect("button", 0, &[1, 2]);
        assert_eq!(followed.to_open, BTreeSet::from([address(1), address(3)]));
        assert!(followed.opened.is_empty(), "nothing is opened by the link alone");

        // The hall opens by itself here, and the door has to follow.
        let followed = effect("clock", 1, &[1]);
        assert_eq!((followed.opened, followed.to_open), (BTreeSet::from([address(1)]), BTreeSet::from([address(3)])));

        // One that the link makes would be secured, and is on nothing else.
        assert_eq!(effect("button", 1, &[2, 9]).to_open, BTreeSet::from([address(9)]));
        assert_eq!(effect("button", 0, &[1, 9]).to_open, BTreeSet::new());
    }

    #[test]
    fn two_states_of_a_project_are_compared() {
        let after = house();
        let source = after.source().replace("object 0 { on porch }", "");
        let before = AuthoredProject::parse(source).expect("the fixture is a project");

        let porch = BTreeSet::from([address(2)]);
        assert_eq!(after.security_change_since(&before).opened, porch);
        assert_eq!(before.security_change_since(&after).secured, porch);

        // How a net has come to be plain does not matter.
        let source = before.source().replace("net porch { security automatic }", "net porch { security plain }");
        let plain = AuthoredProject::parse(source).expect("the fixture is a project");
        assert_eq!(plain.security_change_since(&before).opened, porch);
    }

    /// What is wrong before the edit is not its doing.
    #[test]
    fn an_old_mistake_is_not_reported_again() {
        let source = house().source().replace("on hall also on door", "on porch also on door");
        let project = AuthoredProject::parse(source).expect("the fixture is a project");
        assert!(project.validate_download().is_err());

        let edit = SecurityEdit::Links { device: &id("button"), object: 3, addresses: &[address(4)] };
        assert_eq!(project.security_effect(&edit), SecurityEffect::default());
    }
}
