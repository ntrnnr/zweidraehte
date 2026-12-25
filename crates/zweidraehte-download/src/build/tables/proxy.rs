//! The tables of a coupler that works as a security proxy.
//!
//! A security proxy encrypts or decrypts group traffic as it crosses between secured
//! and unsecured segments. Its tables specify the affected group addresses, which
//! side uses security, the key for each address, and whether the firewall blocks
//! traffic the proxy cannot verify.
//!
//! ```text
//! router object (type 6), primary instance
//!   PID 81  proxied groups     per address: address:u16, key:16,
//!                              side and protection:u8
//!                                80h  secured on the primary side
//!                                40h  secured on the secondary side
//!                                03h  authenticated and encrypted
//! both router objects
//!   PID 80  unicast firewall   0 = on, 1 = off
//!   PID 82  broadcast firewall 0 = on, 1 = off
//! ```
//!
//! A coupler can be a proxy when its hardware declares that capability. The
//! table size in its program does not say so: a program can have one while the
//! hardware it is registered for has no such tables, and then refuses them.
//!
//! A program that can be a proxy gets these on every download of a device
//! whose security is on and which filters group addresses, even with no
//! address to proxy; the list is then empty. All their controls run only on
//! a secure connection.

use zweidraehte_ets_files::schema::{LdCtrlLoad, LdCtrlUnload, LdCtrlWriteProp, LoadControl};
use zweidraehte_proto::address::IndividualAddress;

use super::overflow;
use crate::ImageError;
use crate::build::{BuildError, Builder, before_restart, control};
use crate::image::Image;
use crate::location::{AddressSpace, ResourceLocation};
use crate::procedure::{Control, Procedure};
use crate::provider::{CouplerSide, ProxyFirewall};

/// The interface object type of the router object.
pub(in crate::build) const ROUTER: u16 = 6;
const PROXIED_GROUPS: u16 = 81;
pub(in crate::build) const UNICAST_FIREWALL: u16 = 80;
const BROADCAST_FIREWALL: u16 = 82;
/// A proxied group is authenticated and encrypted.
const AUTHENTICATED_AND_ENCRYPTED: u8 = 0x03;
const ROW: usize = 2 + 16 + 1;

/// Routing settings required by a security proxy. The proxy must inspect traffic it
/// encrypts or decrypts, so these settings override product defaults that bypass
/// processing.
const LINE_CONFIGURATION: [u16; 2] = [52, 53];
const LINE_CONFIGURATION_OF_A_PROXY: &str = "77";
const GROUP_CONFIGURATION: [u16; 2] = [54, 55];
const GROUP_CONFIGURATION_OF_A_PROXY: &str = "1F";

impl Builder<'_> {
    /// Whether the device works as a security proxy: a program that can, on a
    /// device whose security is on and which is given a group filter table.
    ///
    /// A coupler's security is on when it has a tool key. It has no group
    /// objects, so tables of secured group communication are no sign of it.
    fn is_proxy(&self, filters: bool) -> bool {
        let first = self.first();
        filters
            && first.proxied_group_capacity() > 0
            && first.options.is_secure_enabled().value
            && self.device().keys.tool_key().is_some()
    }

    /// The devices whose secured telegrams the proxy checks, each with the last
    /// sequence number known to be used up.
    pub(super) fn proxy_senders(&self, filters: bool) -> Vec<(IndividualAddress, u64)> {
        if !self.is_proxy(filters) {
            return Vec::new();
        }

        let proxy = self.device().keys.security_proxy();
        proxy.into_iter().flat_map(|proxy| proxy.groups()).flat_map(|group| group.senders.iter().copied()).collect()
    }

    /// Format the proxy's tables. `filters` says whether the device is given a
    /// group filter table at all: only a coupler that filters is a proxy.
    pub(super) fn format_proxy_tables(&mut self, filters: bool) -> Result<(), BuildError> {
        if !self.is_proxy(filters) {
            return Ok(());
        }

        let capacity = self.first().proxied_group_capacity();

        // ================================================================================
        // The proxied groups, in address order
        // ================================================================================

        let proxy = self.device().keys.security_proxy();
        let mut groups: Vec<_> = proxy.map(|proxy| proxy.groups().iter().collect()).unwrap_or_default();
        groups.sort_by_key(|group| group.address.0);

        if groups.len() > usize::from(capacity) {
            return Err(overflow("security proxy group key"));
        }

        let mut rows = Vec::with_capacity(groups.len() * ROW);
        for group in &groups {
            rows.extend_from_slice(&group.address.0);
            rows.extend_from_slice(group.key());

            let side = match group.secured_side {
                CouplerSide::Primary => 0x80,
                CouplerSide::Secondary => 0x40,
            };

            rows.push(side | AUTHENTICATED_AND_ENCRYPTED);
        }

        // Where the installation does not say, the firewall is on exactly when
        // the proxy has something to proxy.
        let firewall = proxy
            .and_then(|proxy| proxy.firewall())
            .unwrap_or(ProxyFirewall { unicast: !groups.is_empty(), broadcast: !groups.is_empty() });
        let count = groups.len() as u16;

        self.write_table(ResourceLocation::property(ROUTER, 0, PROXIED_GROUPS, 0), &rows)?;

        // A coupler that keeps its two routing settings in memory, not in
        // those properties, keeps what it has there.
        if let Some(cells) = self.profile().coupler_memory() {
            leave_out_of_memory(&mut self.image, [cells.configuration, cells.group_configuration])?;
        }

        let Some(procedure) = self.procedure.as_mut() else { return Ok(()) };

        insert_controls(procedure, count, firewall);

        for control in procedure.controls_mut() {
            let Some(LoadControl::LdCtrlWriteProp(write)) = control.as_record_mut() else { continue };

            if write.obj_type != Some(ROUTER) {
                continue;
            }

            if LINE_CONFIGURATION.contains(&write.prop_id) {
                write.inline_data = Some(LINE_CONFIGURATION_OF_A_PROXY.into());
            } else if GROUP_CONFIGURATION.contains(&write.prop_id) {
                write.inline_data = Some(GROUP_CONFIGURATION_OF_A_PROXY.into());
            }
        }

        Ok(())
    }
}

/// Take the octets of standard memory at `addresses` out of what `image`
/// writes, so that they stay as the device has them. Whatever else their
/// segment holds is written as before.
fn leave_out_of_memory(image: &mut Image, addresses: [u32; 2]) -> Result<(), ImageError> {
    for address in addresses {
        let location = ResourceLocation::memory(AddressSpace::StandardMemory, address);

        let Some(segment) = image.covering_mut(location, 1) else { continue };

        // A segment without a mask is written whole; it gets one that says
        // so before the two octets are taken out of it.
        if segment.mask().is_none() {
            let defined = vec![0xFF; segment.size() as usize];
            segment.set_mask(Some(defined))?;
        }

        segment.invalidate(address, 1)?;
    }

    Ok(())
}

fn secure(record: LoadControl) -> Control {
    let mut control = control(record);
    control.set_secure_only(true);

    control
}

fn insert_controls(procedure: &mut Procedure, groups: u16, firewall: ProxyFirewall) {
    // Both positions are taken first, as for the security object's block:
    // inserting the unload does not move the later position.
    let unload_at =
        procedure.find_last(|c| matches!(c.as_record(), Some(LoadControl::LdCtrlUnload(_)))).map(|mut cursor| {
            cursor.advance();
            cursor
        });
    let mut at = procedure
        .find_first(|c| matches!(c.as_record(), Some(LoadControl::LdCtrlLoadCompleted(_))))
        .unwrap_or_else(|| before_restart(procedure));

    // A procedure that never unloads a router object gets the primary one
    // unloaded and loaded around the proxy's writes. The load is not
    // completed here: the product's own procedure, or the coupler's
    // configuration that follows, closes it.
    let mut block = Vec::new();
    let unloads_router = procedure
        .controls()
        .iter()
        .any(|c| matches!(c.as_record(), Some(LoadControl::LdCtrlUnload(unload)) if unload.obj_type == Some(ROUTER)));

    if !unloads_router {
        let unload = secure(LoadControl::LdCtrlUnload(LdCtrlUnload { obj_type: Some(ROUTER), ..Default::default() }));

        match unload_at {
            Some(mut cursor) => procedure.insert(&mut cursor, unload),
            None => block.push(unload),
        }

        block.push(secure(LoadControl::LdCtrlLoad(LdCtrlLoad { obj_type: Some(ROUTER), ..Default::default() })));
    }

    // The list is emptied through its length element, then written anew.
    let write = |occurrence: u16, property: u16| LdCtrlWriteProp {
        obj_type: Some(ROUTER),
        occurrence: Some(occurrence),
        prop_id: property,
        start_element: Some(1),
        count: Some(1),
        verify: true,
        ..Default::default()
    };
    block.push(secure(LoadControl::LdCtrlWriteProp(LdCtrlWriteProp {
        start_element: Some(0),
        inline_data: Some("0000".into()),
        ..write(0, PROXIED_GROUPS)
    })));

    if groups > 0 {
        block.push(secure(LoadControl::LdCtrlWriteProp(LdCtrlWriteProp {
            count: Some(groups),
            ..write(0, PROXIED_GROUPS)
        })));
    }

    block.extend(firewall_controls(procedure, firewall, write));

    for control in block {
        procedure.insert(&mut at, control);
    }
}

/// The firewall writes of both router objects, unless the procedure sets
/// the firewall itself.
fn firewall_controls(
    procedure: &Procedure,
    firewall: ProxyFirewall,
    write: impl Fn(u16, u16) -> LdCtrlWriteProp,
) -> Vec<Control> {
    if sets_firewall(procedure) {
        return Vec::new();
    }

    let off = |on: bool| Some(format!("{:02X}", u8::from(!on)));

    let mut controls = Vec::new();
    for occurrence in 0..2 {
        controls.push(secure(LoadControl::LdCtrlWriteProp(LdCtrlWriteProp {
            inline_data: off(firewall.unicast),
            ..write(occurrence, UNICAST_FIREWALL)
        })));
        controls.push(secure(LoadControl::LdCtrlWriteProp(LdCtrlWriteProp {
            inline_data: off(firewall.broadcast),
            ..write(occurrence, BROADCAST_FIREWALL)
        })));
    }

    controls
}

/// Whether `procedure` writes a router object's unicast firewall.
fn sets_firewall(procedure: &Procedure) -> bool {
    procedure.controls().iter().any(|c| {
        matches!(c.as_record(), Some(LoadControl::LdCtrlWriteProp(write))
            if write.obj_type == Some(ROUTER) && write.prop_id == UNICAST_FIREWALL)
    })
}

impl Builder<'_> {
    /// Set the firewall of a program that can be a proxy where the tables above
    /// did not: a proxy that filters nothing, or whose security is off, still
    /// follows what the installation asks of its firewall.
    pub(in crate::build) fn set_firewall(&mut self) {
        if self.first().proxied_group_capacity() == 0 {
            return;
        }

        let Some(firewall) = self.device().keys.security_proxy().and_then(|proxy| proxy.firewall()) else { return };
        let Some(procedure) = self.procedure.as_mut() else { return };

        let mut at = procedure
            .find_first(|c| matches!(c.as_record(), Some(LoadControl::LdCtrlLoadCompleted(_))))
            .unwrap_or_else(|| before_restart(procedure));
        let write = |occurrence: u16, property: u16| LdCtrlWriteProp {
            obj_type: Some(ROUTER),
            occurrence: Some(occurrence),
            prop_id: property,
            start_element: Some(1),
            count: Some(1),
            verify: true,
            ..Default::default()
        };

        for control in firewall_controls(procedure, firewall, write) {
            procedure.insert(&mut at, control);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::Segment;

    /// Where a coupler before firmware 2.0 keeps its two routing settings.
    const SETTINGS: [u32; 2] = [0x011B, 0x011C];

    /// An image of one segment of standard memory at `start`.
    fn image(start: u32, data: Vec<u8>, mask: Option<Vec<u8>>) -> Image {
        let location = ResourceLocation::memory(AddressSpace::StandardMemory, start);
        let mut image = Image::new();
        image.add(Segment::new(location, data, mask).expect("a segment")).expect("the image takes the segment");

        image
    }

    #[test]
    fn a_proxy_keeps_the_line_settings_its_memory_holds() {
        // Memory from 0118h to 011Fh, written whole: the two settings at
        // 011Bh and 011Ch leave what is written, the rest stays.
        let mut written_whole = image(0x0118, vec![0xAA; 8], None);
        leave_out_of_memory(&mut written_whole, SETTINGS).expect("the settings are taken out");

        let segment = written_whole.get(0).expect("the segment");
        assert_eq!(segment.mask(), Some(&[0xFF, 0xFF, 0xFF, 0x00, 0x00, 0xFF, 0xFF, 0xFF][..]));
        assert_eq!(segment.data(), [0xAA; 8], "the data stays as background");

        // What a mask left out before stays out.
        let mask = vec![0x0F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0xFF];
        let mut masked = image(0x0118, vec![0xAA; 8], Some(mask));
        leave_out_of_memory(&mut masked, SETTINGS).expect("the settings are taken out");

        let segment = masked.get(0).expect("the segment");
        assert_eq!(segment.mask(), Some(&[0x0F, 0xFF, 0xFF, 0x00, 0x00, 0xFF, 0x00, 0xFF][..]));
    }

    #[test]
    fn memory_that_holds_no_line_setting_is_written_as_it_was() {
        // A segment that ends before the settings, and one that holds
        // only the first of them.
        let mut before = image(0x0110, vec![0xAA; 8], None);
        leave_out_of_memory(&mut before, SETTINGS).expect("nothing to take out");

        assert_eq!(before.get(0).expect("the segment").mask(), None);

        let mut first_only = image(0x0118, vec![0xAA; 4], None);
        leave_out_of_memory(&mut first_only, SETTINGS).expect("one setting is taken out");

        assert_eq!(first_only.get(0).expect("the segment").mask(), Some(&[0xFF, 0xFF, 0xFF, 0x00][..]));
    }
}
