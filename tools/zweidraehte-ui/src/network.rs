//! The KNX/IP settings of devices and lines among the properties: what there
//! is to show of them, and the edits made there.

use std::net::Ipv4Addr;

use eframe::egui::Ui;
use zweidraehte_editor::ip::{FRIENDLY_NAME_LENGTH, IpSide, first_configuration, first_security, free_addresses};
use zweidraehte_editor::topology::TopologyAction;
use zweidraehte_editor::{Error, ProjectEditor, Session, error_message};
use zweidraehte_project::{
    AuthoredProject, IpAssignment, IpDeviceConfiguration, IpLineConfiguration, IpServiceSecurity, LineDraft, Medium,
    ProjectDevice, ProjectDeviceId, SegmentDraft, SegmentRef, SegmentTopology, parse_domain,
    parse_project_installation_id,
};
use zweidraehte_proto::address::IndividualAddress;

use crate::contents::name_or;
use crate::dialog::{self, Choice, Heading, field};
use crate::icons;
use crate::language::texts;
use crate::navigation::Item;
use crate::properties::{Change, Properties, Request, Section, TextField, find_line, find_segment};

/// What is typed for the KNX/IP side of a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpField {
    Address,
    SubnetMask,
    Gateway,
    FriendlyName,
    MulticastTtl,
    AdditionalAddresses,
}

/// What is typed for a line or a segment besides its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LineField {
    /// The domain address of an open medium.
    Domain,
    /// The same of KNX/IP.
    MulticastAddress,
    Installation,
    LatencyTolerance,
    SyncLatency,
}

/// The services of a device that KNX IP Secure can protect. Routing is not
/// among them, since that is up to the line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpService {
    DeviceManagement,
    Tunnelling,
}

impl IpService {
    pub fn label(self) -> &'static str {
        match self {
            Self::DeviceManagement => texts().device_management,
            Self::Tunnelling => texts().tunnelling,
        }
    }
}

const SERVICES: [IpService; 2] = [IpService::DeviceManagement, IpService::Tunnelling];

/// The services of `ip` that are secured.
pub fn secured_services(ip: &IpDeviceConfiguration) -> Vec<IpService> {
    SERVICES.into_iter().filter(|service| is_secured(Some(ip), *service)).collect()
}

fn is_secured(ip: Option<&IpDeviceConfiguration>, service: IpService) -> bool {
    let Some(security) = ip.and_then(|ip| ip.security.as_ref()) else { return false };

    let state = match service {
        IpService::DeviceManagement => security.device_management,
        IpService::Tunnelling => security.tunnelling,
    };
    state == IpServiceSecurity::Secure
}

const fn service_security(on: bool) -> IpServiceSecurity {
    if on { IpServiceSecurity::Secure } else { IpServiceSecurity::Plain }
}

/// Whether something is secured, to choose.
fn secured_or_not(change: impl Fn(bool) -> Change) -> Vec<(String, Change)> {
    [false, true].map(|on| (secured_label(on).to_owned(), change(on))).into()
}

fn secured_label(on: bool) -> &'static str {
    if on { texts().secured } else { texts().unsecured }
}

// ================================================================================
// What there is to show
// ================================================================================

/// What the product of `device` leaves to the tool, once it is loaded.
fn ip_side(editor: &ProjectEditor, device: &ProjectDevice) -> Option<IpSide> {
    editor.device(&device.id)?.view().ip_side(device.medium)
}

/// The KNX/IP side of a device. Without its product, what the project has is
/// only shown.
pub fn device_properties(properties: Properties, session: &Session, device: &ProjectDevice) -> Properties {
    let side = ip_side(session.editor(), device);
    let ip = device.ip.as_ref();
    if side.is_none() && ip.is_none() {
        return properties;
    }

    let chosen = match ip.map(|ip| ip.assignment) {
        None => texts().not_set_up,
        Some(IpAssignment::AutomaticDhcp) => texts().dhcp,
        Some(IpAssignment::Fixed { .. }) => texts().fixed_address,
    };
    let properties = if side.is_some() {
        let options = vec![
            (texts().dhcp.to_owned(), Request::Edit(Change::Assignment(IpAssignment::AutomaticDhcp))),
            (texts().fixed_address.to_owned(), Request::FixAddress),
        ];
        properties.requests(Section::Network, texts().ip_assignment, options, chosen)
    } else {
        properties.shown(Section::Network, texts().ip_assignment, chosen)
    };
    let Some(ip) = ip else { return properties };

    let mut fields = Vec::new();
    if let IpAssignment::Fixed { address, subnet_mask, default_gateway } = ip.assignment {
        let spelled = |octets: [u8; 4]| Ipv4Addr::from(octets).to_string();
        fields.push((texts().ip_address, IpField::Address, spelled(address)));
        fields.push((texts().subnet_mask, IpField::SubnetMask, spelled(subnet_mask)));
        fields.push((texts().gateway, IpField::Gateway, spelled(default_gateway)));
    }
    fields.push((texts().friendly_name, IpField::FriendlyName, ip.friendly_name.clone()));
    fields.push((texts().multicast_ttl, IpField::MulticastTtl, ip.multicast_ttl.to_string()));

    let additional = &ip.additional_individual_addresses;
    let room = side.map_or(additional.len(), |side| side.additional_addresses);
    if room > 0 {
        let spelled: Vec<_> = additional.iter().map(ToString::to_string).collect();
        fields.push((texts().additional_addresses, IpField::AdditionalAddresses, spelled.join(", ")));
    }

    let mut properties = properties;
    for (label, field, text) in fields {
        properties = match side {
            Some(_) => properties.text(label, TextField::Ip(field), text, ""),
            None => properties.shown(Section::Network, label, text),
        };
    }

    if side.is_some() && additional.len() < room {
        properties.with_action(icons::FILL, texts().fill_addresses, Change::FillAddresses)
    } else {
        properties
    }
}

/// What KNX IP Secure protects of a device.
pub fn service_properties(mut properties: Properties, session: &Session, device: &ProjectDevice) -> Properties {
    let can_secure = ip_side(session.editor(), device).is_some_and(|side| side.is_secure);
    let ip = device.ip.as_ref();
    if !can_secure && ip.is_none_or(|ip| ip.security.is_none()) {
        return properties;
    }

    for service in SERVICES {
        let chosen = secured_label(is_secured(ip, service));

        properties = if can_secure {
            let options = secured_or_not(|on| Change::SecureService(service, on));
            properties.choice(Section::Security, service.label(), options, chosen)
        } else {
            properties.shown(Section::Security, service.label(), chosen)
        };
    }

    properties
}

/// The domain of a line or segment, and what the routers on a KNX/IP line
/// have in common.
pub fn line_properties(properties: Properties, segment: &SegmentTopology) -> Properties {
    let domain = segment.domain.map(|domain| domain.to_string()).unwrap_or_default();

    match segment.medium {
        Medium::Tp1 => return properties,
        Medium::Pl110 | Medium::Rf => {
            return properties.text(texts().domain_address, TextField::Line(LineField::Domain), domain, "");
        }
        Medium::Ip => {}
    }

    let ip = segment.ip;
    let installation = ip.map(|ip| ip.project_installation_id.to_string()).unwrap_or_default();
    let properties = properties
        .text(texts().multicast_address, TextField::Line(LineField::MulticastAddress), domain, "")
        .text(texts().installation, TextField::Line(LineField::Installation), installation, "0.0");
    let Some(ip) = ip else { return properties };

    let tolerance = ip.multicast_latency_tolerance_ms.map(|tolerance| tolerance.to_string()).unwrap_or_default();
    let latency = ip.sync_latency_fraction.map(percent).unwrap_or_default();
    let is_secured = ip.routing == Some(IpServiceSecurity::Secure);

    properties
        .text(
            texts().latency_tolerance,
            TextField::Line(LineField::LatencyTolerance),
            tolerance,
            &IpLineConfiguration::DEFAULT_MULTICAST_LATENCY_TOLERANCE_MS.to_string(),
        )
        .text(
            texts().sync_latency,
            TextField::Line(LineField::SyncLatency),
            latency,
            &percent(IpLineConfiguration::DEFAULT_SYNC_LATENCY_FRACTION),
        )
        .choice(Section::Security, texts().routing, secured_or_not(Change::SecureRouting), secured_label(is_secured))
}

/// A fraction of 255 the way people say it. One decimal is enough to get the
/// same fraction back.
fn percent(fraction: u8) -> String {
    format!("{:.1}", f32::from(fraction) * 100.0 / 255.0).replace('.', texts().decimal_point)
}

fn parse_percent(text: &str) -> Result<u8, String> {
    let number: f32 = text.replace(',', ".").parse().map_err(|_| (texts().no_number)(text))?;

    if (0.0..=100.0).contains(&number) { Ok((number * 2.55).round() as u8) } else { Err((texts().between)("0", "100")) }
}

// ================================================================================
// Editing
// ================================================================================

/// Edit the KNX/IP side of a device, which gets one with this where it has
/// none yet.
fn configure(
    editor: &mut ProjectEditor,
    id: &ProjectDeviceId,
    edit: impl FnOnce(&mut IpDeviceConfiguration, &IpSide) -> Result<(), String>,
) -> Result<(), String> {
    let project = editor.project();
    let device = project.devices.get(id).ok_or(texts().is_gone)?;
    let side = ip_side(editor, device).ok_or(texts().device_not_open)?;

    let name = name_or(&device.labels, id.as_str());
    let mut next = device.ip.clone().unwrap_or_else(|| first_configuration(project, device, &side, name));
    edit(&mut next, &side)?;

    editor
        .set_ip_configuration(id, (texts().changed_named)(id.as_str()), next, &side)
        .map_err(|error| error_message(&error))
}

pub fn assign(editor: &mut ProjectEditor, id: &ProjectDeviceId, assignment: IpAssignment) -> Result<(), String> {
    configure(editor, id, |ip, _| {
        ip.assignment = assignment;
        Ok(())
    })
}

pub fn secure_service(
    editor: &mut ProjectEditor,
    id: &ProjectDeviceId,
    service: IpService,
    on: bool,
) -> Result<(), String> {
    let project = editor.project();
    // A device that is not commissioned securely has no settings to change.
    let first = project.devices.get(id).map(|device| first_security(project, device));

    configure(editor, id, |ip, _| {
        if ip.security.is_none() && on {
            ip.security = first;
        }
        if let Some(security) = &mut ip.security {
            match service {
                IpService::DeviceManagement => security.device_management = service_security(on),
                IpService::Tunnelling => security.tunnelling = service_security(on),
            }
        }
        Ok(())
    })
}

/// Give the device all the additional addresses it takes.
pub fn fill_addresses(editor: &mut ProjectEditor, id: &ProjectDeviceId) -> Result<(), String> {
    let project = editor.project();
    let free = project.devices.get(id).map(|device| free_addresses(project, device, usize::from(u8::MAX)));

    configure(editor, id, |ip, side| {
        let missing = side.additional_addresses.saturating_sub(ip.additional_individual_addresses.len());
        ip.additional_individual_addresses.extend(free.into_iter().flatten().take(missing));
        Ok(())
    })
}

/// Take over what was typed for the KNX/IP side of a device.
pub fn enter_for_device(
    editor: &mut ProjectEditor,
    id: &ProjectDeviceId,
    field: IpField,
    text: &str,
) -> Result<(), String> {
    configure(editor, id, |ip, side| {
        match field {
            IpField::Address | IpField::SubnetMask | IpField::Gateway => {
                let typed = parse_ip_address(text)?;

                if let IpAssignment::Fixed { address, subnet_mask, default_gateway } = &mut ip.assignment {
                    match field {
                        IpField::SubnetMask => *subnet_mask = typed,
                        IpField::Gateway => *default_gateway = typed,
                        _ => *address = typed,
                    }
                }
            }
            IpField::FriendlyName => {
                let is_latin = text.chars().all(|character| u32::from(character) <= 0xFF);
                if text.chars().count() > FRIENDLY_NAME_LENGTH || !is_latin {
                    return Err((texts().friendly_name_rule)(FRIENDLY_NAME_LENGTH));
                }
                ip.friendly_name = text.to_owned();
            }
            IpField::MulticastTtl => ip.multicast_ttl = parse_number(text)?,
            IpField::AdditionalAddresses => {
                let parts = text.split([',', ';', ' ']).filter(|part| !part.is_empty());
                let addresses: Vec<IndividualAddress> = parts
                    .map(|part| part.parse().map_err(|_| (texts().no_individual_address)(part)))
                    .collect::<Result<_, _>>()?;

                if addresses.len() > side.additional_addresses {
                    return Err((texts().too_many_addresses)(side.additional_addresses));
                }
                ip.additional_individual_addresses = addresses;
            }
        }
        Ok(())
    })
}

fn parse_number<T: std::str::FromStr + Bounded>(text: &str) -> Result<T, String> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err((texts().no_number)(text));
    }

    text.parse().map_err(|_| (texts().between)("0", T::MOST))
}

/// The numbers that are typed here, with the highest one.
trait Bounded {
    const MOST: &'static str;
}

impl Bounded for u8 {
    const MOST: &'static str = "255";
}

impl Bounded for u16 {
    const MOST: &'static str = "65535";
}

fn parse_ip_address(text: &str) -> Result<[u8; 4], String> {
    text.trim().parse::<Ipv4Addr>().map(|address| address.octets()).map_err(|_| (texts().no_ip_address)(text.trim()))
}

/// Take over what was typed for a line or a segment.
pub fn enter_for_line(editor: &mut ProjectEditor, at: SegmentRef, field: LineField, text: &str) -> Result<(), String> {
    // An empty text stands for the value that everybody uses.
    let given = (!text.is_empty()).then_some(text);

    match field {
        LineField::Domain | LineField::MulticastAddress => {
            let medium = editor.project().segment(at).ok_or(texts().is_gone)?.medium;
            let domain = parse_domain(medium, given).map_err(|error| match medium {
                Medium::Rf => (texts().no_rf_domain)(text),
                Medium::Pl110 => (texts().no_power_line_domain)(text),
                Medium::Ip => (texts().no_ip_address)(text),
                Medium::Tp1 => error.to_string(),
            })?;

            if at.is_main() {
                edit_line(editor, at, |line| line.domain = domain)
            } else {
                edit_segment(editor, at, |segment| segment.domain = domain)
            }
        }
        LineField::Installation => {
            let id = parse_project_installation_id(text).map_err(|_| (texts().no_installation)(text))?;

            edit_line(editor, at, |line| match &mut line.ip {
                Some(ip) => ip.project_installation_id = id,
                None => {
                    line.ip = Some(IpLineConfiguration {
                        project_installation_id: id,
                        multicast_latency_tolerance_ms: None,
                        sync_latency_fraction: None,
                        routing: None,
                    });
                }
            })
        }
        LineField::LatencyTolerance => {
            let tolerance = given.map(parse_number).transpose()?;

            edit_ip_line(editor, at, |ip| ip.multicast_latency_tolerance_ms = tolerance)
        }
        LineField::SyncLatency => {
            let fraction = given.map(parse_percent).transpose()?;

            edit_ip_line(editor, at, |ip| ip.sync_latency_fraction = fraction)
        }
    }
    .map_err(|error| error_message(&error))
}

pub fn secure_routing(editor: &mut ProjectEditor, at: SegmentRef, on: bool) -> zweidraehte_editor::Result<()> {
    edit_ip_line(editor, at, |ip| ip.routing = Some(service_security(on)))
}

fn edit_ip_line(
    editor: &mut ProjectEditor,
    at: SegmentRef,
    edit: impl FnOnce(&mut IpLineConfiguration),
) -> zweidraehte_editor::Result<()> {
    edit_line(editor, at, |line| {
        if let Some(ip) = &mut line.ip {
            edit(ip);
        }
    })
}

/// What a line is written with.
pub fn line_draft(project: &AuthoredProject, at: SegmentRef) -> zweidraehte_editor::Result<LineDraft> {
    let line = find_line(project, at).ok_or(Error::UnknownLine(at.area, at.line))?;

    Ok(LineDraft { number: line.number, name: line.name, medium: line.medium, domain: line.domain, ip: line.ip })
}

/// What a segment behind a coupler is written with.
pub fn segment_draft(project: &AuthoredProject, at: SegmentRef) -> zweidraehte_editor::Result<SegmentDraft> {
    let segment = find_segment(project, at).ok_or(Error::UnknownSegment(at))?;

    Ok(SegmentDraft { number: at.segment, name: segment.name, medium: segment.medium, domain: segment.domain })
}

pub fn edit_line(
    editor: &mut ProjectEditor,
    at: SegmentRef,
    edit: impl FnOnce(&mut LineDraft),
) -> zweidraehte_editor::Result<()> {
    let mut draft = line_draft(editor.project(), at)?;
    edit(&mut draft);

    editor.apply_topology(&TopologyAction::UpdateLine { area: at.area, line: at.line, draft })
}

pub fn edit_segment(
    editor: &mut ProjectEditor,
    at: SegmentRef,
    edit: impl FnOnce(&mut SegmentDraft),
) -> zweidraehte_editor::Result<()> {
    let mut draft = segment_draft(editor.project(), at)?;
    edit(&mut draft);

    editor.apply_topology(&TopologyAction::UpdateSegment { at, draft })
}

// ================================================================================
// A fixed address
// ================================================================================

/// The dialog for a fixed address, which only works with a subnet mask and a
/// gateway, so none of the three can be typed on its own first.
pub struct AddressForm {
    pub item: Item,
    address: String,
    subnet_mask: String,
    gateway: String,
    wants_focus: bool,
}

impl AddressForm {
    pub fn new(item: Item) -> Self {
        Self {
            item,
            address: String::new(),
            subnet_mask: "255.255.255.0".into(),
            gateway: String::new(),
            wants_focus: true,
        }
    }

    pub fn assignment(&self) -> Result<IpAssignment, String> {
        Ok(IpAssignment::Fixed {
            address: parse_ip_address(&self.address)?,
            subnet_mask: parse_ip_address(&self.subnet_mask)?,
            default_gateway: parse_ip_address(&self.gateway)?,
        })
    }

    /// Returns whether to use it, once that is decided.
    pub fn show(&mut self, ui: &Ui) -> Option<bool> {
        let is_valid = self.assignment().is_ok();
        let heading = Heading {
            id: "fixed address",
            icon: icons::NETWORK,
            title: texts().fixed_address_title,
            width: dialog::WIDTH,
        };
        let choices = [Choice { text: texts().apply, answer: true, is_enabled: is_valid }];

        let answer = dialog::show(ui, &heading, &choices, false, |ui| {
            let fields = [
                (texts().ip_address, &mut self.address),
                (texts().subnet_mask, &mut self.subnet_mask),
                (texts().gateway, &mut self.gateway),
            ];
            for (label, text) in fields {
                // What is not typed yet is nothing to complain about.
                let problem =
                    Some(&*text).filter(|text| !text.is_empty()).and_then(|text| parse_ip_address(text).err());
                let input = field(ui, label, text, "", problem.as_deref());

                if std::mem::take(&mut self.wants_focus) {
                    input.request_focus();
                }
            }
        });

        answer.or((is_valid && dialog::is_entered(ui)).then_some(true))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fraction_comes_back_from_its_percentage() {
        for fraction in 0..=u8::MAX {
            assert_eq!(parse_percent(&percent(fraction)), Ok(fraction));
        }
        assert_eq!(parse_percent("10,2"), Ok(26));
        assert!(parse_percent("101").is_err());
        assert!(parse_percent("NaN").is_err());
    }

    #[test]
    fn a_number_out_of_range_is_told_from_no_number() {
        assert_eq!(parse_number::<u8>("16"), Ok(16));
        assert_eq!(parse_number::<u8>("256"), Err((texts().between)("0", "255")));
        assert_eq!(parse_number::<u16>("+1"), Err((texts().no_number)("+1")));
        assert_eq!(parse_number::<u16>(""), Err((texts().no_number)("")));
    }
}
