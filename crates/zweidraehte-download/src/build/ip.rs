//! Tasks 9 and 10: tool-managed KNX/IP configuration and IP Secure.
//!
//! Both write properties of the KNXnet/IP parameter object (type 11) from
//! image data, inserted before the procedure's final restart; a KNXnet/IP
//! router gets its IP configuration behind the load of its router object
//! instead. The device applies them only after a restart.

use zweidraehte_ets_files::schema::{LdCtrlInvokeFunctionProp, LdCtrlLoadImageProp, LdCtrlWriteProp, LoadControl};
use zweidraehte_project::{IpAssignment, IpServiceSecurity};

use super::transliteration::{Unspellable, transliterate};
use super::{BuildError, Builder, before_restart, control};
use crate::access::AccessErrorKind;
use crate::image::Segment;
use crate::location::ResourceLocation;
use crate::options::DownloadOptions;
use crate::procedure::{Control, CredentialReport, Cursor, InternalAction, Procedure, ToleranceScope};

/// The KNXnet/IP parameter object.
const IP_PARAMETERS: u16 = 11;
/// The friendly name's fixed length.
const FRIENDLY_NAME_LENGTH: usize = 30;

fn location(property_id: u16) -> ResourceLocation {
    ResourceLocation::property(IP_PARAMETERS, 0, property_id, 0)
}

/// A verified write of `count` elements of `property_id` from the image.
fn write(property_id: u16, count: Option<u16>) -> Control {
    control(LoadControl::LdCtrlWriteProp(LdCtrlWriteProp {
        obj_type: Some(IP_PARAMETERS),
        prop_id: property_id,
        count,
        verify: true,
        ..Default::default()
    }))
}

/// The router object, and the properties of it a KNXnet/IP router's load
/// procedure writes right after loading it.
const ROUTER: u16 = 6;
const ROUTER_CONFIGURATION: std::ops::RangeInclusive<u16> = 52..=55;

/// Insert IP configuration before the final restart. For a KNXnet/IP router that
/// loads its router object, insert it after the last such load and its configuration
/// writes.
fn configuration_cursor(procedure: &Procedure, router: bool) -> Cursor {
    let router_load = router
        .then(|| {
            procedure.find_last(|control| {
                matches!(control.as_record(), Some(LoadControl::LdCtrlLoad(load)) if load.obj_type == Some(ROUTER))
            })
        })
        .flatten();

    let Some(mut cursor) = router_load else { return before_restart(procedure) };

    cursor.advance();

    while procedure.get(cursor).is_some_and(|control| {
        matches!(
            control.as_record(),
            Some(LoadControl::LdCtrlWriteProp(write))
                if write.obj_type == Some(ROUTER) && ROUTER_CONFIGURATION.contains(&write.prop_id)
        )
    }) {
        cursor.advance();
    }

    cursor
}

impl Builder<'_> {
    /// Task 9.
    ///
    /// A device the project gives no configuration has none of these
    /// properties written, although its product's IP side is the tool's.
    pub(super) fn add_ip_config_data(&mut self) -> Result<(), BuildError> {
        let first = self.first();

        if !self.options.contains(DownloadOptions::IP_CONFIGURATION)
            || !self.device().has_tool_managed_ip_configuration()
        {
            return Ok(());
        }

        let Some(ip) = self.device().topology.ip.as_ref() else { return Ok(()) };

        let router = self.device().is_ip_router();

        // The image data each write sends; the MAC address is only read back.
        let mut data: Vec<(u16, Vec<u8>)> = vec![(51, ip.project_installation_id.encode().to_be_bytes().to_vec())];
        data.push((66, ip.routing_multicast_address.to_vec()));
        data.push((67, vec![ip.multicast_ttl]));
        data.push((76, friendly_name(&ip.friendly_name)?));
        data.push((55, vec![if matches!(ip.assignment, IpAssignment::Fixed { .. }) { 0x01 } else { 0x04 }]));

        if let IpAssignment::Fixed { address, subnet_mask, default_gateway } = ip.assignment {
            data.push((60, address.to_vec()));
            data.push((61, subnet_mask.to_vec()));
            data.push((62, default_gateway.to_vec()));
        }

        let additional = first.options.additional_addresses_count().value;

        if additional > 0 {
            let device = u16::from_be_bytes(self.device().individual_address.0);
            let mut words = vec![0xFFFF_u16; additional as usize];

            for (word, address) in words.iter_mut().zip(&ip.additional_individual_addresses) {
                *word = (device & 0xFF00) | (u16::from_be_bytes(address.0) & 0x00FF);
            }

            data.push((53, words.iter().flat_map(|word| word.to_be_bytes()).collect()));
        }

        self.image.merge(Segment::canvas(location(64), 6));

        for (property_id, bytes) in &data {
            self.image.merge(Segment::unmasked(location(*property_id), bytes.clone()));
        }

        let Some(procedure) = self.procedure.as_mut() else { return Ok(()) };

        let mut cursor = configuration_cursor(procedure, router);
        procedure.insert(
            &mut cursor,
            control(LoadControl::LdCtrlLoadImageProp(LdCtrlLoadImageProp {
                obj_type: Some(IP_PARAMETERS),
                prop_id: 64,
                ..Default::default()
            })),
        );

        for (property_id, bytes) in &data {
            let count = match property_id {
                76 => Some(FRIENDLY_NAME_LENGTH as u16),
                53 => Some((bytes.len() / 2) as u16),
                _ => None,
            };

            procedure.insert(&mut cursor, write(*property_id, count));
        }

        self.require_restart = true;

        Ok(())
    }
}

/// The friendly name as 30 octets of Latin-1, zero-padded.
///
/// Preserve names representable in Latin-1. Otherwise transliterate the entire name
/// to ASCII, including its Latin-1 characters. Trim the result, truncate it to 30
/// bytes, and pad with zeros.
fn friendly_name(name: &str) -> Result<Vec<u8>, BuildError> {
    let latin_1 = |text: &str| text.chars().map(|c| u8::try_from(u32::from(c)).ok()).collect::<Option<Vec<u8>>>();

    let mut bytes = match latin_1(trim(name)) {
        Some(bytes) => bytes,
        None => {
            let ascii = transliterate(name).map_err(|Unspellable(unit)| {
                BuildError::Unsupported(format!("friendly name character U+{unit:04X} has no ASCII spelling"))
            })?;
            latin_1(trim(&ascii)).expect("a transliteration is ASCII")
        }
    };

    bytes.resize(FRIENDLY_NAME_LENGTH, 0);

    Ok(bytes)
}

/// A name without the white space around it.
///
/// The four information separators count as white space here, as they do
/// for the tools a device is named by.
// TODO: U+180E, which those tools still take for a space.
fn trim(name: &str) -> &str {
    name.trim_matches(|c: char| c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}'))
}

impl Builder<'_> {
    /// Task 10.
    ///
    /// Three service families are switched in the order routing (5), device
    /// management (3), tunnelling (4). Each family's data precedes the function
    /// call that enables or disables it. Disabling a family the device lacks is
    /// not an error, so that call is wrapped in a temporary error mapping.
    ///
    /// Apply these settings to secure-capable products with tool-managed IP
    /// configuration. If the project supplies no IP security configuration, disable
    /// all three service families.
    pub(super) fn add_ip_security_config_data(&mut self) -> Result<(), BuildError> {
        if !self.options.contains(DownloadOptions::IP_CONFIGURATION)
            || !self.first().options.is_secure_enabled().value
            || !self.device().has_tool_managed_ip_configuration()
        {
            return Ok(());
        }

        let intent = self.device().topology.ip.as_ref().and_then(|ip| ip.security.as_ref());

        // The keys belong to a configuration: without one none is used.
        let secrets = intent.and_then(|_| self.device().keys.ip_secure());
        let first = self.first();

        // Routing is secured by the backbone key and the timing its
        // configuration names.
        let routing = intent
            .filter(|intent| intent.routing == IpServiceSecurity::Secure)
            .and_then(|intent| secrets?.backbone_key().map(|key| (key, intent)));
        let hashes: Option<Vec<[u8; 16]>> = secrets
            .map(|secrets| secrets.password_hashes().map(|(_, hash)| *hash).collect())
            .filter(|hashes: &Vec<_>| !hashes.is_empty());
        let authentication = secrets.and_then(|secrets| secrets.device_authentication_code());
        let users = intent.filter(|intent| intent.tunnelling == IpServiceSecurity::Secure).map(|intent| {
            let mut users: Vec<(u8, u8)> =
                intent.tunnelling_users.iter().map(|user| (user.user_id.get(), user.address_index)).collect();
            users.sort();
            users.dedup();

            users
        });

        if let Some(hashes) = &hashes
            && hashes.len() > usize::from(first.options.max_user_entries().value)
        {
            return Err(BuildError::TableOverflow { table: "user" });
        }

        if let Some(users) = &users
            && users.len() > usize::from(first.options.max_tunneling_user_entries().value)
        {
            return Err(BuildError::TableOverflow { table: "tunnelling user" });
        }

        let mut image: Vec<(u16, Vec<u8>)> = Vec::new();

        let Some(procedure) = self.procedure.as_mut() else { return Ok(()) };

        let mut cursor = before_restart(procedure);
        let add = |procedure: &mut Procedure, cursor: &mut Cursor, mut control: Control| {
            if control.as_record().is_some() {
                control.set_secure_only(true);
            }

            procedure.insert(cursor, control);
        };
        let report = |credential| Control::internal(InternalAction::ReportCredential(credential));
        let switch = |procedure: &mut Procedure, cursor: &mut Cursor, family: u8, enabled: bool| {
            let invoke = control(LoadControl::LdCtrlInvokeFunctionProp(LdCtrlInvokeFunctionProp {
                obj_type: Some(IP_PARAMETERS),
                prop_id: 94,
                inline_data: Some(format!("0000{family:02X}{:02X}", u8::from(enabled))),
                ..Default::default()
            }));

            // A device may answer that it has no such function when a family
            // is switched off; that is tolerated for this one call.
            let tolerate = |tolerated| {
                Control::internal(InternalAction::Tolerate {
                    failure: AccessErrorKind::ControlFailed,
                    scope: ToleranceScope::EveryControl,
                    tolerated,
                })
            };
            let mut controls = vec![invoke];

            if !enabled {
                controls.insert(0, tolerate(true));
                controls.push(tolerate(false));
            }

            for mut control in controls {
                control.set_secure_only(true);
                procedure.insert(cursor, control);
            }
        };

        // Routing.
        if let Some((key, intent)) = routing {
            image.push((91, key.to_vec()));
            add(procedure, &mut cursor, write(91, None));
            add(procedure, &mut cursor, report(CredentialReport::IpRoutingBackboneKey));
            image.push((95, intent.multicast_latency_tolerance_ms.to_be_bytes().to_vec()));
            add(procedure, &mut cursor, write(95, None));
            image.push((96, vec![intent.sync_latency_fraction]));
            add(procedure, &mut cursor, write(96, None));
        }

        switch(procedure, &mut cursor, 5, routing.is_some());

        // Device management, and the authentication data both families share.
        let mut authenticated = false;
        let mut authentication_data =
            |procedure: &mut Procedure, cursor: &mut Cursor, image: &mut Vec<(u16, Vec<u8>)>| {
                if authenticated || (hashes.is_none() && authentication.is_none()) {
                    return;
                }

                authenticated = true;

                if let Some(code) = authentication {
                    image.push((92, code.to_vec()));
                    add(procedure, cursor, write(92, None));
                    add(procedure, cursor, report(CredentialReport::DeviceAuthenticationKey));
                }

                if let Some(hashes) = &hashes {
                    let count = hashes.len() as u16;
                    add(
                        procedure,
                        cursor,
                        control(LoadControl::LdCtrlWriteProp(LdCtrlWriteProp {
                            obj_type: Some(IP_PARAMETERS),
                            prop_id: 93,
                            start_element: Some(0),
                            verify: true,
                            inline_data: Some(format!("{count:04X}")),
                            ..Default::default()
                        })),
                    );
                    image.push((93, hashes.iter().flatten().copied().collect()));
                    add(procedure, cursor, write(93, (count != 1).then_some(count)));
                    add(procedure, cursor, report(CredentialReport::DeviceManagementPasswordHash));
                }
            };

        if hashes.is_some() {
            authentication_data(procedure, &mut cursor, &mut image);
        }

        switch(procedure, &mut cursor, 3, hashes.is_some());

        // Tunnelling.
        if let Some(users) = &users {
            authentication_data(procedure, &mut cursor, &mut image);

            let count = users.len() as u16;
            add(
                procedure,
                &mut cursor,
                control(LoadControl::LdCtrlWriteProp(LdCtrlWriteProp {
                    obj_type: Some(IP_PARAMETERS),
                    prop_id: 97,
                    start_element: Some(0),
                    verify: true,
                    inline_data: Some(format!("{count:04X}")),
                    ..Default::default()
                })),
            );

            if count > 0 {
                image.push((97, users.iter().flat_map(|(user, address)| [*user, *address]).collect()));
                add(procedure, &mut cursor, write(97, (count != 1).then_some(count)));
            }
        }

        switch(procedure, &mut cursor, 4, users.is_some());

        if image.iter().any(|(property_id, _)| matches!(property_id, 91..=93)) {
            self.required_apdu_length = self.required_apdu_length.max(21);
        }

        for (property_id, bytes) in image {
            self.image.merge(Segment::unmasked(location(property_id), bytes));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use zweidraehte_ets_files::schema::{LdCtrlLoad, LdCtrlLoadCompleted, LdCtrlRestart};

    use super::*;

    /// A router's procedure as far as the place of its IP configuration
    /// goes: the router object is loaded and configured, then the device
    /// restarts.
    fn router_procedure(loads_router: bool) -> Procedure {
        let router_write = |prop_id| {
            control(LoadControl::LdCtrlWriteProp(LdCtrlWriteProp {
                obj_type: Some(ROUTER),
                prop_id,
                ..Default::default()
            }))
        };

        let mut procedure = Procedure::new();

        if loads_router {
            procedure
                .append(control(LoadControl::LdCtrlLoad(LdCtrlLoad { obj_type: Some(ROUTER), ..Default::default() })));
            procedure.append(router_write(52));
            procedure.append(router_write(54));
        }

        // Another property of the router object is not its configuration.
        procedure.append(router_write(57));
        procedure.append(control(LoadControl::LdCtrlLoadCompleted(LdCtrlLoadCompleted {
            obj_type: Some(ROUTER),
            ..Default::default()
        })));
        procedure.append(control(LoadControl::LdCtrlRestart(LdCtrlRestart::default())));

        procedure
    }

    #[test]
    fn a_routers_ip_configuration_follows_the_load_of_its_router_object() {
        // Behind the load and the two configuration writes that follow it.
        let procedure = router_procedure(true);
        assert_eq!(configuration_cursor(&procedure, true), {
            let mut behind = procedure.begin();
            (0..3).for_each(|_| behind.advance());
            behind
        });

        // Any other device takes the place before the restart, and so does
        // a router whose procedure loads no router object.
        assert_eq!(configuration_cursor(&procedure, false), before_restart(&procedure));

        let unloaded = router_procedure(false);
        assert_eq!(configuration_cursor(&unloaded, true), before_restart(&unloaded));
    }

    /// Verify that Latin-1 names survive unchanged and that other names use ASCII
    /// throughout. Both forms are trimmed, limited to 30 bytes and padded.
    #[test]
    fn a_friendly_name_is_latin_1_or_ascii_throughout() {
        let padded = |text: &[u8]| {
            let mut bytes = text.to_vec();
            bytes.resize(FRIENDLY_NAME_LENGTH, 0);

            bytes
        };

        assert_eq!(friendly_name("").expect("no name"), padded(b""));
        assert_eq!(friendly_name("  K\u{fc}che \u{1f}").expect("Latin-1"), padded(b"K\xfcche"));

        // One character beyond Latin-1 respells the umlaut as well.
        assert_eq!(friendly_name("K\u{fc}che \u{416}").expect("ASCII"), padded(b"Kueche Zh"));

        // The space a transliteration ends on goes with the trimming, as
        // the two surrogates of a character outside the plane do.
        assert_eq!(friendly_name("\u{65e5}\u{672c} \u{1F600}").expect("ASCII"), padded(b"Ri Ben"));

        // Thirty octets are kept, of either spelling.
        assert_eq!(friendly_name(&"\u{e4}".repeat(40)).expect("Latin-1"), vec![0xe4; 30]);
        assert_eq!(friendly_name(&"\u{416}".repeat(40)).expect("ASCII"), b"Zh".repeat(15));

        // A character the table ends short of refuses the name.
        assert!(
            matches!(friendly_name("a\u{4ff}"), Err(BuildError::Unsupported(message)) if message.contains("U+04FF"))
        );
    }
}
