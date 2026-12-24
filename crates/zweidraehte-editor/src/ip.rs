//! The KNX/IP side of a device: what its product leaves to the tool, and how
//! an operator sets it.

use std::collections::BTreeSet;
use std::num::NonZeroU8;

use zweidraehte_commissioning::has_ip_side;
use zweidraehte_ets_files::product::{IpConfigurationMode, ProductData};
use zweidraehte_ets_files::schema::BusAccessType;
use zweidraehte_project::{
    AuthoredProject, IpAssignment, IpDeviceConfiguration, IpLineConfiguration, IpSecurityIntent, IpServiceSecurity,
    IpTunnellingUserBinding, Medium, ProjectDevice, ProjectDeviceId,
};
use zweidraehte_proto::address::IndividualAddress;

use crate::{Error, ProductView, ProjectEditor, Result};

/// The most characters of a friendly name.
pub const FRIENDLY_NAME_LENGTH: usize = 30;

/// How many routers a multicast telegram passes, for a device that is set up
/// here.
const MULTICAST_TTL: u8 = 16;

/// The user that manages the device.
pub(crate) const MANAGEMENT: NonZeroU8 = NonZeroU8::MIN;

/// What a product lets the tool configure of a device's KNX/IP side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct IpSide {
    /// How many individual addresses the device takes besides its own, for the
    /// tunnels it offers.
    pub additional_addresses: usize,
    /// How many IP Secure passwords it takes, that of the management included,
    /// and how many of their users can have a tunnel.
    pub users: usize,
    pub tunnelling_users: usize,
    /// Whether it has KNX IP Secure.
    pub is_secure: bool,
}

/// A connection that a product offers to computers.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProductInterface {
    /// The number by which a project says something about it.
    pub number: u8,
    pub kind: BusAccessType,
    /// What the product calls it, if it does.
    pub name: Option<String>,
}

impl ProductView {
    /// The KNX/IP side of the product on a line of `medium`, or on no line yet.
    /// `None` where it has none, or where its own parameters configure it.
    pub fn ip_side(&self, medium: Option<Medium>) -> Option<IpSide> {
        ip_side(self.device.selected_product()?.product(), medium)
    }

    /// The connections that the product offers to computers.
    pub fn bus_interfaces(&self) -> Vec<ProductInterface> {
        let interfaces = self.device.selected_product().map(|selected| selected.product().bus_interfaces());

        // A project names them by the number at the end of their identifiers.
        let number = |index: usize, id: &str| {
            let of_id = id.rsplit_once("_BI-").and_then(|(_, number)| number.parse().ok());
            of_id.or_else(|| u8::try_from(index + 1).ok())
        };
        let interfaces = interfaces.unwrap_or_default().iter().enumerate();

        interfaces
            .filter_map(|(index, interface)| {
                Some(ProductInterface {
                    number: number(index, &interface.id)?,
                    kind: interface.access_type,
                    name: interface.text.clone(),
                })
            })
            .collect()
    }
}

/// See [`ProductView::ip_side`].
pub(crate) fn ip_side(product: &ProductData, medium: Option<Medium>) -> Option<IpSide> {
    let options = product.programming_options();

    // The hardware tells whether there is one. A line is only asked where it
    // does not, and a twisted-pair one adds nothing to what the product says.
    let medium = medium.unwrap_or(Medium::Tp1);

    let is_ours = has_ip_side(medium, product.mask_version_id(), product.hardware_ip_enabled())
        && options.ip_configuration().value == IpConfigurationMode::Tool;

    is_ours.then(|| IpSide {
        additional_addresses: options.additional_addresses_count().value as usize,
        users: options.max_user_entries().value.into(),
        tunnelling_users: options.max_tunneling_user_entries().value.into(),
        is_secure: options.is_secure_enabled().value,
    })
}

/// The configuration of a device that has none yet: its address comes from
/// DHCP, and nothing of it is secured.
pub fn first_configuration(
    project: &AuthoredProject,
    device: &ProjectDevice,
    side: &IpSide,
    name: &str,
) -> IpDeviceConfiguration {
    IpDeviceConfiguration {
        assignment: IpAssignment::AutomaticDhcp,
        multicast_ttl: MULTICAST_TTL,
        friendly_name: name.chars().take(FRIENDLY_NAME_LENGTH).collect(),
        additional_individual_addresses: Vec::new(),
        security: side.is_secure.then(|| first_security(project, device)),
        password_users: Vec::new(),
    }
}

/// The security settings of a device that has none yet: those of its line,
/// and no service of its own secured.
pub fn first_security(project: &AuthoredProject, device: &ProjectDevice) -> IpSecurityIntent {
    let line = project.ip_line_of(device).and_then(|line| line.ip);
    let line = line.as_ref();

    IpSecurityIntent {
        routing: IpLineConfiguration::routing_of(line),
        device_management: IpServiceSecurity::Plain,
        tunnelling: IpServiceSecurity::Plain,
        multicast_latency_tolerance_ms: IpLineConfiguration::multicast_latency_tolerance_ms_of(line),
        sync_latency_fraction: IpLineConfiguration::sync_latency_fraction_of(line),
        tunnelling_users: Vec::new(),
    }
}

/// `count` individual addresses that nothing on the line of `device` has, the
/// ones after its own first. Fewer where the line is full, and none for a device
/// that is on no line.
pub fn free_addresses(project: &AuthoredProject, device: &ProjectDevice, count: usize) -> Vec<IndividualAddress> {
    let Some(place) = device.place else { return Vec::new() };
    let own = device.address.map_or(0, |address| address.device());
    let taken = project.used_addresses();

    (own..=u8::MAX)
        .chain(1..own)
        .map(|number| IndividualAddress::new(place.area, place.line, number))
        .filter(|address| address.device() != 0 && !taken.contains(&address.0))
        .take(count)
        .collect()
}

/// The address with the number a tunnelling user is bound to: 0 is the
/// device's own one, which it may not have yet, and the additional ones follow.
pub fn tunnel_address(
    own: Option<IndividualAddress>,
    additional: &[IndividualAddress],
    index: u8,
) -> Option<IndividualAddress> {
    match usize::from(index).checked_sub(1) {
        None => own,
        Some(index) => additional.get(index).copied(),
    }
}

/// The user whose password opens the connection `number` of a device.
///
/// ETS numbers the tunnels from 1, and the project the addresses they have. The
/// first address is the device's own, which is a tunnel only where the device
/// takes no others (`is_on_own`). Where the project does not secure the tunnel,
/// it is the user that [`assign_users`] would give it. `None` where that one has
/// another tunnel already.
pub(crate) fn tunnel_user(ip: Option<&IpDeviceConfiguration>, number: u8, is_on_own: bool) -> Option<NonZeroU8> {
    let users = ip.and_then(|ip| ip.security.as_ref()).map_or(&[][..], |security| &security.tunnelling_users);
    let bound = users.iter().find(|user| user.address_index + u8::from(is_on_own) == number);
    if let Some(user) = bound {
        return Some(user.user_id);
    }

    let next = NonZeroU8::new(number)?.checked_add(1)?;
    (!users.iter().any(|user| user.user_id == next)).then_some(next)
}

/// Give every tunnel of `next` a user with a password where tunnelling is
/// secured, and drop the users nothing needs.
///
/// A tunnel is an address of the device. One that was there `before` keeps its
/// user, and so the password its clients know, wherever it is in the list now.
pub(crate) fn assign_users(before: &IpDeviceConfiguration, next: &mut IpDeviceConfiguration, side: &IpSide) {
    let additional = next.additional_individual_addresses.clone();
    let Some(security) = &mut next.security else {
        next.password_users.clear();
        return;
    };

    // The device's own address, which is `None` here, stays what it is.
    let tunnel = |additional: &[IndividualAddress], index: u8| match usize::from(index).checked_sub(1) {
        None => Some(None),
        Some(index) => additional.get(index).copied().map(Some),
    };

    let mut bindings = Vec::new();
    if security.tunnelling == IpServiceSecurity::Secure {
        let old = before.security.iter().flat_map(|security| &security.tunnelling_users);
        let old: Vec<_> = old
            .filter_map(|user| {
                let address = tunnel(&before.additional_individual_addresses, user.address_index)?;
                Some((address, user.user_id))
            })
            .collect();
        let user_of = |address| old.iter().find(|(tunnel, _)| *tunnel == address).map(|(_, user)| *user);

        // The device tunnels on its own address where it takes no others, or
        // where the project says so.
        let has_own = side.additional_addresses == 0 || user_of(None).is_some();
        let slots = (0..=u8::MAX).filter(|index| *index > 0 || has_own);
        let slots: Vec<_> = slots.map_while(|index| Some((index, tunnel(&additional, index)?))).collect();

        // User 1 is the management.
        let kept: BTreeSet<_> = slots.iter().filter_map(|(_, address)| user_of(*address)).collect();
        let mut free = (2..=u8::MAX)
            .filter_map(NonZeroU8::new)
            .filter(|user| !kept.contains(user) && usize::from(user.get()) <= side.users);

        for (address_index, address) in slots {
            let Some(user_id) = user_of(address).or_else(|| free.next()) else { continue };
            bindings.push(IpTunnellingUserBinding { user_id, address_index });
        }
        bindings.truncate(side.tunnelling_users);
    }

    let is_secured = [security.device_management, security.tunnelling].contains(&IpServiceSecurity::Secure);
    let last = bindings.iter().map(|user| user.user_id.get()).max().unwrap_or(1);
    security.tunnelling_users = bindings;

    // The device numbers the passwords, so there is no gap between them.
    next.password_users = if is_secured { (1..=last).filter_map(NonZeroU8::new).collect() } else { Vec::new() };
}

impl ProjectEditor {
    /// Give a device the KNX/IP configuration `next`. The users of its secured
    /// tunnels follow from its addresses, and their passwords are generated by
    /// the next save.
    pub fn set_ip_configuration(
        &mut self,
        id: &ProjectDeviceId,
        label: impl Into<String>,
        mut next: IpDeviceConfiguration,
        side: &IpSide,
    ) -> Result<()> {
        let device = self.project().devices.get(id).ok_or_else(|| Error::UnknownDevice(id.clone()))?;

        // An edit of anything else leaves the users as they were written.
        let what_matters = |ip: &IpDeviceConfiguration| {
            let services = ip.security.as_ref().map(|security| (security.device_management, security.tunnelling));
            (services, ip.additional_individual_addresses.clone())
        };
        let nothing = first_configuration(self.project(), device, side, "");
        let before = device.ip.as_ref().unwrap_or(&nothing);
        if what_matters(before) != what_matters(&next) {
            assign_users(before, &mut next, side);
        }

        self.edit_device_draft(id, label, |draft| draft.ip = Some(next))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIDE: IpSide = IpSide { additional_addresses: 4, users: 5, tunnelling_users: 4, is_secure: true };

    fn address(number: u8) -> IndividualAddress {
        IndividualAddress::new(1, 1, number)
    }

    fn configuration(tunnelling: IpServiceSecurity, tunnels: &[u8]) -> IpDeviceConfiguration {
        IpDeviceConfiguration {
            assignment: IpAssignment::AutomaticDhcp,
            multicast_ttl: MULTICAST_TTL,
            friendly_name: "Interface".into(),
            additional_individual_addresses: tunnels.iter().map(|number| address(*number)).collect(),
            security: Some(IpSecurityIntent {
                routing: IpServiceSecurity::Plain,
                device_management: IpServiceSecurity::Secure,
                tunnelling,
                multicast_latency_tolerance_ms: 2000,
                sync_latency_fraction: 26,
                tunnelling_users: Vec::new(),
            }),
            password_users: Vec::new(),
        }
    }

    /// The users with passwords, and the address each user with a tunnel has.
    fn users(ip: &IpDeviceConfiguration) -> (Vec<u8>, Vec<(u8, u8)>) {
        let bindings = ip.security.iter().flat_map(|security| &security.tunnelling_users);
        let bindings = bindings.map(|user| {
            let at = tunnel_address(Some(address(1)), &ip.additional_individual_addresses, user.address_index);
            (user.user_id.get(), at.expect("the address is there").device())
        });

        (ip.password_users.iter().map(|user| user.get()).collect(), bindings.collect())
    }

    #[test]
    fn a_tunnel_keeps_its_user_when_others_come_and_go() {
        use IpServiceSecurity::{Plain, Secure};
        let follow = |before: &IpDeviceConfiguration, mut next: IpDeviceConfiguration| {
            assign_users(before, &mut next, &SIDE);
            next
        };

        let plain = follow(&configuration(Plain, &[]), configuration(Plain, &[11, 12]));
        assert_eq!(users(&plain), (vec![1], vec![]), "the management is secured");

        let two = follow(&plain, configuration(Secure, &[11, 12]));
        assert_eq!(users(&two), (vec![1, 2, 3], vec![(2, 11), (3, 12)]));

        let one = follow(&two, configuration(Secure, &[12]));
        assert_eq!(users(&one), (vec![1, 2, 3], vec![(3, 12)]), "no gap in the passwords");

        let three = follow(&one, configuration(Secure, &[13, 12, 14]));
        assert_eq!(users(&three), (vec![1, 2, 3, 4], vec![(2, 13), (3, 12), (4, 14)]));

        let mut nothing = configuration(Plain, &[13]);
        nothing.security.as_mut().expect("it has some").device_management = Plain;
        assert_eq!(users(&follow(&three, nothing)), (vec![], vec![]));
    }

    #[test]
    fn a_device_without_other_addresses_tunnels_on_its_own() {
        let before = configuration(IpServiceSecurity::Plain, &[]);
        let mut next = configuration(IpServiceSecurity::Secure, &[]);
        assign_users(&before, &mut next, &IpSide { additional_addresses: 0, ..SIDE });

        assert_eq!(users(&next), (vec![1, 2], vec![(2, 1)]));
    }
}
