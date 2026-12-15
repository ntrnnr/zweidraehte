//! The topology editor's forms and the edits they ask for.
//!
//! A form is a short list of fields, each either text or a choice among a
//! few words. Which fields show follows the other fields: a domain only for
//! a medium that has one, the KNX/IP line values only for a KNX/IP line,
//! a fixed address only for a fixed assignment. Confirming a form reads
//! the fields by the project file's own rules (`zweidraehte_project`'s
//! topology input) into a [`TopologyAction`]; what the action means for the
//! rest of the project is checked when it is applied to the source.
//!
//! Text fields are edited at their end only. The values are short, and a
//! cursor would buy little for its keys.

use zweidraehte_project::{
    CouplerRoutingPolicy, DomainAddress, IpAssignmentKind, IpDeviceConfiguration, IpDeviceInput, IpLineConfiguration,
    IpServiceSecurity, LineDraft, Medium, ProjectDeviceId, SegmentDraft, SegmentRef, TopologyArea, TopologyLine,
    TopologySegment,
};
use zweidraehte_proto::address::IndividualAddress;

/// One edit of the topology, ready to apply to the source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TopologyAction {
    AddArea {
        number: u8,
        name: String,
    },
    UpdateArea {
        number: u8,
        new_number: u8,
        name: String,
    },
    RemoveArea(u8),
    AddLine {
        area: u8,
        draft: LineDraft,
    },
    UpdateLine {
        area: u8,
        line: u8,
        draft: LineDraft,
    },
    RemoveLine {
        area: u8,
        line: u8,
    },
    /// A new sub-segment; its coupler is chosen from the catalogue next.
    AddSegment {
        area: u8,
        line: u8,
        draft: SegmentDraft,
    },
    UpdateSegment {
        at: SegmentRef,
        draft: SegmentDraft,
    },
    /// Delete a sub-segment and its coupler, which goes with it.
    RemoveSegment {
        at: SegmentRef,
        coupler: ProjectDeviceId,
    },
    MoveDevice {
        device: ProjectDeviceId,
        address: IndividualAddress,
        segment: u8,
    },
    RemoveDevice(ProjectDeviceId),
    /// A device's coupler routing and KNX/IP values.
    DeviceSettings {
        device: ProjectDeviceId,
        routing: Option<CouplerRoutingPolicy>,
        ip: Option<IpDeviceConfiguration>,
    },
}

/// What a form edits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormKind {
    /// A new area, or the existing area `existing`.
    Area {
        existing: Option<u8>,
    },
    Line {
        area: u8,
        existing: Option<u8>,
    },
    Segment {
        area: u8,
        line: u8,
        existing: Option<u8>,
    },
    Move {
        device: ProjectDeviceId,
    },
    /// `ip_line` is the line the device's KNX/IP side is on, where it has
    /// one; without it the device takes no KNX/IP values.
    DeviceSettings {
        device: ProjectDeviceId,
        address: IndividualAddress,
        ip_line: Option<Option<IpLineConfiguration>>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKey {
    Number,
    Name,
    Medium,
    Domain,
    ProjectInstallation,
    MulticastLatency,
    SyncLatency,
    Address,
    Segment,
    Routing,
    IpAssignment,
    IpAddress,
    SubnetMask,
    DefaultGateway,
    MulticastTtl,
    FriendlyName,
    AdditionalAddresses,
    IpRouting,
    IpDeviceManagement,
    IpTunnelling,
    PasswordUsers,
    TunnellingUsers,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldValue {
    Text(String),
    Choice { options: &'static [&'static str], selected: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub key: FieldKey,
    pub label: &'static str,
    pub value: FieldValue,
}

const LINE_MEDIA: &[&str] = &["tp1", "pl110", "rf", "ip"];
const SEGMENT_MEDIA: &[&str] = &["tp1", "pl110", "rf"];
const ROUTING: &[&str] = &["filter", "route_all", "block_all"];
const ASSIGNMENT: &[&str] = &["none", "dhcp", "fixed"];
const SECURITY: &[&str] = &["-", "plain", "secure"];

fn text(key: FieldKey, label: &'static str, value: impl Into<String>) -> Field {
    Field { key, label, value: FieldValue::Text(value.into()) }
}

fn choice(key: FieldKey, label: &'static str, options: &'static [&'static str], value: &str) -> Field {
    let selected = options.iter().position(|option| *option == value).unwrap_or(0);
    Field { key, label, value: FieldValue::Choice { options, selected } }
}

fn medium_word(medium: Medium) -> &'static str {
    match medium {
        Medium::Tp1 => "tp1",
        Medium::Pl110 => "pl110",
        Medium::Rf => "rf",
        Medium::Ip => "ip",
    }
}

fn routing_word(routing: Option<CouplerRoutingPolicy>) -> &'static str {
    match routing {
        Some(CouplerRoutingPolicy::RouteAll) => "route_all",
        Some(CouplerRoutingPolicy::BlockAll) => "block_all",
        Some(CouplerRoutingPolicy::Filter) | None => "filter",
    }
}

fn security_word(security: Option<IpServiceSecurity>) -> &'static str {
    match security {
        None => "-",
        Some(IpServiceSecurity::Plain) => "plain",
        Some(IpServiceSecurity::Secure) => "secure",
    }
}

fn joined<T: std::fmt::Display>(values: impl IntoIterator<Item = T>) -> String {
    values.into_iter().map(|value| value.to_string()).collect::<Vec<_>>().join(", ")
}

fn ipv4(value: Option<[u8; 4]>) -> String {
    value.map_or_else(String::new, |octets| std::net::Ipv4Addr::from(octets).to_string())
}

/// What a form proposes where the operator does not care to choose, as a
/// KNX tool does: a domain address for each medium that has one, and the
/// KNX/IP line values. Every proposal can be changed in the form.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TopologyDefaults {
    pub domains: Vec<(Medium, DomainAddress)>,
    /// The project and installation of a new KNX/IP line: another KNX/IP
    /// line's, or the specification's default 0.0.
    pub ip: Option<IpLineConfiguration>,
}

impl TopologyDefaults {
    fn domain(&self, medium: Medium) -> String {
        self.domains
            .iter()
            .find(|(candidate, _)| *candidate == medium)
            .map_or_else(String::new, |(_, domain)| domain.to_string())
    }
}

/// An open topology form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologyForm {
    pub title: String,
    pub kind: FormKind,
    pub fields: Vec<Field>,
    /// Index into `fields` of the focused field, always a shown one.
    pub focus: usize,
    pub error: Option<String>,
    pub defaults: TopologyDefaults,
}

impl TopologyForm {
    fn new(title: impl Into<String>, kind: FormKind, fields: Vec<Field>) -> Self {
        let mut form =
            Self { title: title.into(), kind, fields, focus: 0, error: None, defaults: TopologyDefaults::default() };
        form.focus = form.shown().first().copied().unwrap_or(0);

        form
    }

    pub fn new_area(number: u8) -> Self {
        Self::new("New area", FormKind::Area { existing: None }, vec![
            text(FieldKey::Number, "Number", number.to_string()),
            text(FieldKey::Name, "Name", ""),
        ])
    }

    pub fn edit_area(area: &TopologyArea) -> Self {
        Self::new(format!("Area {}", area.number), FormKind::Area { existing: Some(area.number) }, vec![
            text(FieldKey::Number, "Number", area.number.to_string()),
            text(FieldKey::Name, "Name", area.name.clone()),
        ])
    }

    pub fn new_line(area: u8, number: u8, defaults: TopologyDefaults) -> Self {
        let ip = defaults.ip;
        Self::new(
            format!("New line in area {area}"),
            FormKind::Line { area, existing: None },
            line_fields(number, "", Medium::Tp1, None, ip),
        )
        .with_defaults(defaults)
    }

    /// Propose `defaults` when the medium changes.
    pub fn with_defaults(mut self, defaults: TopologyDefaults) -> Self {
        self.defaults = defaults;
        self
    }

    pub fn edit_line(line: &TopologyLine) -> Self {
        Self::new(
            format!("Line {}.{}", line.area, line.number),
            FormKind::Line { area: line.area, existing: Some(line.number) },
            line_fields(line.number, &line.name, line.medium, line.domain.map(|domain| domain.to_string()), line.ip),
        )
    }

    pub fn new_segment(area: u8, line: u8, number: u8, defaults: TopologyDefaults) -> Self {
        let domain = defaults.domain(Medium::Rf);
        Self::new(
            format!("New segment on line {area}.{line}"),
            FormKind::Segment { area, line, existing: None },
            segment_fields(number, "", Medium::Rf, Some(domain)),
        )
        .with_defaults(defaults)
    }

    pub fn edit_segment(segment: &TopologySegment) -> Self {
        let at = segment.at;
        Self::new(
            format!("Segment {}.{}/{}", at.area, at.line, at.segment),
            FormKind::Segment { area: at.area, line: at.line, existing: Some(at.segment) },
            segment_fields(at.segment, &segment.name, segment.medium, segment.domain.map(|domain| domain.to_string())),
        )
    }

    pub fn move_device(device: ProjectDeviceId, address: IndividualAddress, segment: u8) -> Self {
        Self::new(format!("Move {device}"), FormKind::Move { device }, vec![
            text(FieldKey::Address, "Address", address.to_string()),
            text(FieldKey::Segment, "Segment (0: the line)", segment.to_string()),
        ])
    }

    pub fn device_settings(
        device: ProjectDeviceId,
        address: IndividualAddress,
        routing: Option<CouplerRoutingPolicy>,
        ip: Option<&IpDeviceConfiguration>,
        ip_line: Option<Option<IpLineConfiguration>>,
    ) -> Self {
        let input = ip.map(IpDeviceInput::from_configuration).unwrap_or_default();

        let assignment = match input.assignment {
            None => "none",
            Some(IpAssignmentKind::Dhcp) => "dhcp",
            Some(IpAssignmentKind::Fixed) => "fixed",
        };

        let fields = vec![
            choice(FieldKey::Routing, "Routing", ROUTING, routing_word(routing)),
            choice(FieldKey::IpAssignment, "IP assignment", ASSIGNMENT, assignment),
            text(FieldKey::IpAddress, "IP address", ipv4(input.ip_address)),
            text(FieldKey::SubnetMask, "Subnet mask", ipv4(input.subnet_mask)),
            text(FieldKey::DefaultGateway, "Default gateway", ipv4(input.default_gateway)),
            text(
                FieldKey::MulticastTtl,
                "Multicast TTL",
                input.multicast_ttl.map_or_else(|| "16".into(), |ttl| ttl.to_string()),
            ),
            text(FieldKey::FriendlyName, "Friendly name", input.friendly_name.clone().unwrap_or_default()),
            text(FieldKey::AdditionalAddresses, "Additional addresses", joined(&input.additional_addresses)),
            choice(
                FieldKey::IpDeviceManagement,
                "Device management security",
                SECURITY,
                security_word(input.device_management),
            ),
            choice(FieldKey::IpTunnelling, "Tunnelling security", SECURITY, security_word(input.tunnelling)),
            text(FieldKey::PasswordUsers, "Password users", joined(input.password_users.iter().map(|user| user.get()))),
            text(
                FieldKey::TunnellingUsers,
                "Tunnelling users (USER:INDEX)",
                joined(
                    input
                        .tunnelling_users
                        .iter()
                        .map(|binding| format!("{}:{}", binding.user_id, binding.address_index)),
                ),
            ),
        ];
        Self::new(format!("Settings of {device}"), FormKind::DeviceSettings { device, address, ip_line }, fields)
    }

    fn field(&self, key: FieldKey) -> Option<&Field> {
        self.fields.iter().find(|field| field.key == key)
    }

    fn text(&self, key: FieldKey) -> &str {
        match self.field(key).map(|field| &field.value) {
            Some(FieldValue::Text(value)) => value.trim(),
            _ => "",
        }
    }

    fn chosen(&self, key: FieldKey) -> &'static str {
        match self.field(key).map(|field| &field.value) {
            Some(FieldValue::Choice { options, selected }) => options[*selected],
            _ => "",
        }
    }

    fn medium(&self) -> Medium {
        match self.chosen(FieldKey::Medium) {
            "pl110" => Medium::Pl110,
            "rf" => Medium::Rf,
            "ip" => Medium::Ip,
            _ => Medium::Tp1,
        }
    }

    /// Whether the field `key` shows, given the other fields.
    pub fn is_shown(&self, key: FieldKey) -> bool {
        let ip_device = matches!(&self.kind, FormKind::DeviceSettings { ip_line: Some(_), .. });

        match key {
            FieldKey::Domain => self.medium() != Medium::Tp1,
            FieldKey::ProjectInstallation
            | FieldKey::MulticastLatency
            | FieldKey::SyncLatency
            | FieldKey::IpRouting => matches!(self.kind, FormKind::Line { .. }) && self.medium() == Medium::Ip,
            FieldKey::Routing => {
                matches!(&self.kind, FormKind::DeviceSettings { address, .. } if address.device() == 0)
            }
            FieldKey::IpAssignment => ip_device,
            FieldKey::IpAddress | FieldKey::SubnetMask | FieldKey::DefaultGateway => {
                ip_device && self.chosen(FieldKey::IpAssignment) == "fixed"
            }
            FieldKey::MulticastTtl
            | FieldKey::FriendlyName
            | FieldKey::AdditionalAddresses
            | FieldKey::IpDeviceManagement
            | FieldKey::IpTunnelling
            | FieldKey::PasswordUsers
            | FieldKey::TunnellingUsers => ip_device && self.chosen(FieldKey::IpAssignment) != "none",
            _ => true,
        }
    }

    /// The indices of the shown fields, in order.
    pub fn shown(&self) -> Vec<usize> {
        (0..self.fields.len()).filter(|&index| self.is_shown(self.fields[index].key)).collect()
    }

    fn step(&mut self, forward: bool) {
        let shown = self.shown();

        let Some(at) = shown.iter().position(|&index| index == self.focus) else {
            self.focus = shown.first().copied().unwrap_or(0);

            return;
        };

        let next = if forward { (at + 1) % shown.len() } else { (at + shown.len() - 1) % shown.len() };

        self.focus = shown[next];
    }

    pub fn next_field(&mut self) {
        self.step(true);
    }

    pub fn previous_field(&mut self) {
        self.step(false);
    }

    /// Type into the focused text field.
    pub fn insert(&mut self, character: char) {
        if let Some(FieldValue::Text(value)) = self.fields.get_mut(self.focus).map(|field| &mut field.value) {
            value.push(character);
            self.error = None;
        }
    }

    pub fn backspace(&mut self) {
        if let Some(FieldValue::Text(value)) = self.fields.get_mut(self.focus).map(|field| &mut field.value) {
            value.pop();
            self.error = None;
        }
    }

    /// Choose the next or previous option of the focused choice field.
    ///
    /// A new medium brings its proposed domain, unless the domain shown
    /// is one the operator typed rather than a proposal.
    pub fn cycle(&mut self, forward: bool) {
        let before = self.medium();

        if let Some(FieldValue::Choice { options, selected }) =
            self.fields.get_mut(self.focus).map(|field| &mut field.value)
        {
            *selected =
                if forward { (*selected + 1) % options.len() } else { (*selected + options.len() - 1) % options.len() };
            self.error = None;
        }

        let after = self.medium();

        if before != after {
            let shown = self.text(FieldKey::Domain).to_owned();
            let proposal = shown.is_empty() || shown == self.defaults.domain(before);
            let proposed = self.defaults.domain(after);

            if proposal
                && let Some(Field { value: FieldValue::Text(domain), .. }) =
                    self.fields.iter_mut().find(|field| field.key == FieldKey::Domain)
            {
                *domain = proposed;
            }
        }
    }

    /// The edit the form asks for, or why its values are not one.
    pub fn confirm(&self) -> Result<TopologyAction, String> {
        let number = |label: &str| -> Result<u8, String> {
            self.text(FieldKey::Number).parse::<u8>().map_err(|_| format!("the {label} number is a number 0..255"))
        };
        let name = self.text(FieldKey::Name).to_owned();

        match &self.kind {
            FormKind::Area { existing } => {
                let number = number("area")?;
                Ok(match existing {
                    None => TopologyAction::AddArea { number, name },
                    Some(existing) => TopologyAction::UpdateArea { number: *existing, new_number: number, name },
                })
            }
            FormKind::Line { area, existing } => {
                let medium = self.medium();

                let ip = if medium == Medium::Ip {
                    let optional = |key, label: &str| -> Result<Option<u16>, String> {
                        let value = self.text(key);
                        (!value.is_empty())
                            .then(|| value.parse::<u16>().map_err(|_| format!("the {label} is a number")))
                            .transpose()
                    };
                    let latency = optional(FieldKey::MulticastLatency, "multicast latency tolerance")?;
                    let fraction = optional(FieldKey::SyncLatency, "sync latency fraction")?
                        .map(|value| u8::try_from(value).map_err(|_| "the sync latency fraction is 0..255".to_owned()))
                        .transpose()?;

                    let routing = match self.chosen(FieldKey::IpRouting) {
                        "plain" => Some(IpServiceSecurity::Plain),
                        "secure" => Some(IpServiceSecurity::Secure),
                        _ => None,
                    };

                    Some(
                        zweidraehte_project::ip_line(
                            self.text(FieldKey::ProjectInstallation),
                            latency,
                            fraction,
                            routing,
                        )
                        .map_err(|error| error.to_string())?,
                    )
                } else {
                    None
                };

                let draft = LineDraft { number: number("line")?, name, medium, domain: self.domain(medium)?, ip };

                Ok(match existing {
                    None => TopologyAction::AddLine { area: *area, draft },
                    Some(line) => TopologyAction::UpdateLine { area: *area, line: *line, draft },
                })
            }
            FormKind::Segment { area, line, existing } => {
                let medium = self.medium();
                let draft = SegmentDraft { number: number("segment")?, name, medium, domain: self.domain(medium)? };

                Ok(match existing {
                    None => TopologyAction::AddSegment { area: *area, line: *line, draft },
                    Some(segment) => TopologyAction::UpdateSegment {
                        at: SegmentRef { area: *area, line: *line, segment: *segment },
                        draft,
                    },
                })
            }
            FormKind::Move { device } => {
                let address = crate::download::parse_individual_address(self.text(FieldKey::Address))
                    .ok_or_else(|| "the address is written area.line.device".to_owned())?;
                let segment = self
                    .text(FieldKey::Segment)
                    .parse::<u8>()
                    .map_err(|_| "the segment is a number 0..255".to_owned())?;

                Ok(TopologyAction::MoveDevice { device: device.clone(), address, segment })
            }
            FormKind::DeviceSettings { device, address, ip_line } => {
                let routing = (address.device() == 0).then(|| match self.chosen(FieldKey::Routing) {
                    "route_all" => CouplerRoutingPolicy::RouteAll,
                    "block_all" => CouplerRoutingPolicy::BlockAll,
                    _ => CouplerRoutingPolicy::Filter,
                });

                let ip = match ip_line {
                    Some(line) => self.ip_input()?.build(line.as_ref()).map_err(|error| error.to_string())?,
                    None => None,
                };

                Ok(TopologyAction::DeviceSettings { device: device.clone(), routing, ip })
            }
        }
    }

    fn domain(&self, medium: Medium) -> Result<Option<zweidraehte_project::DomainAddress>, String> {
        let value = (medium != Medium::Tp1).then(|| self.text(FieldKey::Domain));
        zweidraehte_project::parse_domain(medium, value).map_err(|error| error.to_string())
    }

    /// The KNX/IP device fields as entered; empty where the assignment is
    /// `none`.
    fn ip_input(&self) -> Result<IpDeviceInput, String> {
        let assignment = match self.chosen(FieldKey::IpAssignment) {
            "dhcp" => IpAssignmentKind::Dhcp,
            "fixed" => IpAssignmentKind::Fixed,
            _ => return Ok(IpDeviceInput::default()),
        };

        let address = |key, label: &str| -> Result<Option<[u8; 4]>, String> {
            if assignment != IpAssignmentKind::Fixed || self.text(key).is_empty() {
                return Ok(None);
            }

            zweidraehte_project::parse_ipv4(self.text(key)).map(Some).map_err(|error| format!("{label}: {error}"))
        };
        let list = |key| self.text(key).split(',').map(str::trim).filter(|item| !item.is_empty()).collect::<Vec<_>>();
        let security = |key| match self.chosen(key) {
            "plain" => Some(IpServiceSecurity::Plain),
            "secure" => Some(IpServiceSecurity::Secure),
            _ => None,
        };
        let ttl = self.text(FieldKey::MulticastTtl);
        let friendly_name = self.text(FieldKey::FriendlyName);

        Ok(IpDeviceInput {
            assignment: Some(assignment),
            ip_address: address(FieldKey::IpAddress, "IP address")?,
            subnet_mask: address(FieldKey::SubnetMask, "subnet mask")?,
            default_gateway: address(FieldKey::DefaultGateway, "default gateway")?,
            multicast_ttl: (!ttl.is_empty())
                .then(|| ttl.parse::<u8>().map_err(|_| "the multicast TTL is a number 1..255".to_owned()))
                .transpose()?,
            friendly_name: (!friendly_name.is_empty()).then(|| friendly_name.to_owned()),
            additional_addresses: list(FieldKey::AdditionalAddresses)
                .into_iter()
                .map(|item| {
                    crate::download::parse_individual_address(item)
                        .ok_or_else(|| format!("`{item}` is no individual address"))
                })
                .collect::<Result<_, _>>()?,
            device_management: security(FieldKey::IpDeviceManagement),
            tunnelling: security(FieldKey::IpTunnelling),
            password_users: list(FieldKey::PasswordUsers)
                .into_iter()
                .map(|item| zweidraehte_project::parse_ip_user(item).map_err(|error| error.to_string()))
                .collect::<Result<_, _>>()?,
            tunnelling_users: list(FieldKey::TunnellingUsers)
                .into_iter()
                .map(|item| zweidraehte_project::parse_tunnelling_user(item).map_err(|error| error.to_string()))
                .collect::<Result<_, _>>()?,
        })
    }

    /// The rows the form shows: label, value and whether it has the focus.
    pub fn rows(&self) -> Vec<(&'static str, String, bool)> {
        self.shown()
            .into_iter()
            .map(|index| {
                let field = &self.fields[index];

                let value = match &field.value {
                    FieldValue::Text(value) => value.clone(),
                    FieldValue::Choice { options, selected } => format!("◂ {} ▸", options[*selected]),
                };

                (field.label, value, index == self.focus)
            })
            .collect()
    }
}

fn line_fields(
    number: u8,
    name: &str,
    medium: Medium,
    domain: Option<String>,
    ip: Option<IpLineConfiguration>,
) -> Vec<Field> {
    vec![
        text(FieldKey::Number, "Number", number.to_string()),
        text(FieldKey::Name, "Name", name),
        choice(FieldKey::Medium, "Medium", LINE_MEDIA, medium_word(medium)),
        text(FieldKey::Domain, "Domain", domain.unwrap_or_default()),
        text(
            FieldKey::ProjectInstallation,
            "Project.installation (PID 51)",
            ip.map_or_else(String::new, |ip| ip.project_installation_id.to_string()),
        ),
        text(
            FieldKey::MulticastLatency,
            "Latency tolerance ms (IP Secure)",
            ip.and_then(|ip| ip.multicast_latency_tolerance_ms).map_or_else(String::new, |value| value.to_string()),
        ),
        text(
            FieldKey::SyncLatency,
            "Sync latency % (IP Secure)",
            ip.and_then(|ip| ip.sync_latency_fraction).map_or_else(String::new, |value| value.to_string()),
        ),
        choice(
            FieldKey::IpRouting,
            "Routing security (IP Secure)",
            SECURITY,
            security_word(ip.and_then(|ip| ip.routing)),
        ),
    ]
}

fn segment_fields(number: u8, name: &str, medium: Medium, domain: Option<String>) -> Vec<Field> {
    vec![
        text(FieldKey::Number, "Number", number.to_string()),
        text(FieldKey::Name, "Name", name),
        choice(FieldKey::Medium, "Medium", SEGMENT_MEDIA, medium_word(medium)),
        text(FieldKey::Domain, "Domain", domain.unwrap_or_default()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use zweidraehte_project::{DomainAddress, ProjectInstallationId};

    fn focus(form: &mut TopologyForm, key: FieldKey) {
        form.focus = form.fields.iter().position(|field| field.key == key).expect("the form has the field");
    }

    fn set(form: &mut TopologyForm, key: FieldKey, value: &str) {
        focus(form, key);

        while matches!(&form.fields[form.focus].value, FieldValue::Text(text) if !text.is_empty()) {
            form.backspace();
        }

        value.chars().for_each(|character| form.insert(character));
    }

    #[test]
    fn a_new_line_shows_what_its_medium_takes() {
        let defaults = TopologyDefaults {
            domains: vec![
                (Medium::Rf, DomainAddress::Rf([0, 0xFA, 9, 9, 9, 9])),
                (Medium::Ip, DomainAddress::Ip([224, 0, 23, 12])),
            ],
            ip: Some(IpLineConfiguration {
                project_installation_id: ProjectInstallationId::new(0, 0).expect("in range"),
                multicast_latency_tolerance_ms: None,
                sync_latency_fraction: None,
                routing: None,
            }),
        };
        let mut form = TopologyForm::new_line(1, 3, defaults);
        let shown = |form: &TopologyForm| form.shown().iter().map(|&index| form.fields[index].key).collect::<Vec<_>>();
        assert_eq!(shown(&form), [FieldKey::Number, FieldKey::Name, FieldKey::Medium]);

        set(&mut form, FieldKey::Name, "radio");
        focus(&mut form, FieldKey::Medium);
        form.cycle(true);
        form.cycle(true);

        assert_eq!(shown(&form), [FieldKey::Number, FieldKey::Name, FieldKey::Medium, FieldKey::Domain]);
        assert_eq!(form.text(FieldKey::Domain), "00:FA:09:09:09:09", "RF brings its proposed domain");

        set(&mut form, FieldKey::Domain, "00:FA:01:02:03:04");

        assert_eq!(
            form.confirm(),
            Ok(TopologyAction::AddLine {
                area: 1,
                draft: LineDraft {
                    number: 3,
                    name: "radio".into(),
                    medium: Medium::Rf,
                    domain: Some(DomainAddress::Rf([0, 0xFA, 1, 2, 3, 4])),
                    ip: None,
                },
            })
        );

        focus(&mut form, FieldKey::Medium);
        form.cycle(true);

        assert!(shown(&form).contains(&FieldKey::ProjectInstallation));
        assert_eq!(form.text(FieldKey::Domain), "00:FA:01:02:03:04", "a typed domain stays");

        set(&mut form, FieldKey::Domain, "224.0.23.12");

        let Ok(TopologyAction::AddLine { draft, .. }) = form.confirm() else { panic!("an IP line with the proposals") };

        assert_eq!(draft.ip.map(|ip| ip.project_installation_id), ProjectInstallationId::new(0, 0));

        set(&mut form, FieldKey::ProjectInstallation, "");

        let error = form.confirm().expect_err("an IP line needs its project and installation");
        assert!(error.contains("like 1.0"), "{error}");

        set(&mut form, FieldKey::ProjectInstallation, "42.3");

        let Ok(TopologyAction::AddLine { draft, .. }) = form.confirm() else { panic!("an IP line") };

        assert_eq!(draft.ip.map(|ip| ip.project_installation_id), ProjectInstallationId::new(42, 3));
    }

    #[test]
    fn fields_step_over_the_hidden_ones() {
        let mut form = TopologyForm::new_segment(1, 1, 1, TopologyDefaults::default());

        assert_eq!(form.fields[form.focus].key, FieldKey::Number);

        for expected in [FieldKey::Name, FieldKey::Medium, FieldKey::Domain, FieldKey::Number] {
            form.next_field();
            assert_eq!(form.fields[form.focus].key, expected);
        }

        focus(&mut form, FieldKey::Medium);
        form.cycle(false);
        form.cycle(false);
        form.next_field();

        assert_eq!(form.fields[form.focus].key, FieldKey::Number, "TP1 has no domain to stop at");
    }

    #[test]
    fn device_settings_read_routing_and_ip_values() {
        let line = IpLineConfiguration {
            project_installation_id: ProjectInstallationId::new(1, 0).expect("in range"),
            multicast_latency_tolerance_ms: None,
            sync_latency_fraction: None,
            routing: Some(IpServiceSecurity::Secure),
        };
        let device: ProjectDeviceId = "router".parse().expect("identifier");

        let mut form = TopologyForm::device_settings(
            device.clone(),
            IndividualAddress::new(1, 1, 0),
            Some(CouplerRoutingPolicy::Filter),
            None,
            Some(Some(line)),
        );

        assert_eq!(
            form.confirm(),
            Ok(TopologyAction::DeviceSettings {
                device: device.clone(),
                routing: Some(CouplerRoutingPolicy::Filter),
                ip: None
            })
        );

        focus(&mut form, FieldKey::IpAssignment);
        form.cycle(true);
        form.cycle(true);
        set(&mut form, FieldKey::IpAddress, "192.0.2.10");
        set(&mut form, FieldKey::SubnetMask, "255.255.255.0");

        assert!(form.confirm().is_err(), "a fixed address needs its gateway and name");

        set(&mut form, FieldKey::DefaultGateway, "192.0.2.1");
        set(&mut form, FieldKey::FriendlyName, "Bench router");
        set(&mut form, FieldKey::AdditionalAddresses, "1.1.250, 1.1.251");

        let Ok(TopologyAction::DeviceSettings { ip: Some(ip), .. }) = form.confirm() else { panic!("IP values") };

        assert_eq!(ip.additional_individual_addresses.len(), 2);
        assert_eq!(ip.multicast_ttl, 16);

        let plain = TopologyForm::device_settings(device, IndividualAddress::new(1, 1, 5), None, None, None);
        assert!(plain.shown().is_empty(), "an ordinary device off KNX/IP has nothing to set");
    }

    #[test]
    fn a_move_reads_its_address_and_segment() {
        let device: ProjectDeviceId = "switch".parse().expect("identifier");
        let mut form = TopologyForm::move_device(device.clone(), IndividualAddress::new(1, 1, 10), 0);
        set(&mut form, FieldKey::Address, "1.2.3");

        assert_eq!(
            form.confirm(),
            Ok(TopologyAction::MoveDevice { device, address: IndividualAddress::new(1, 2, 3), segment: 0 })
        );

        set(&mut form, FieldKey::Address, "1.2");

        assert!(form.confirm().is_err());
    }
}
