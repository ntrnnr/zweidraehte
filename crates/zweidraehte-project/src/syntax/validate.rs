//! Format-independent validation of authored projects before commissioning.
//!
//! Validation establishes topology and security invariants that need no product
//! package. Product-aware checks remain in the lowering/compiler boundary, where
//! the exact project-local catalogue selection is available.

use std::collections::{BTreeMap, BTreeSet};
use std::marker::PhantomData;

use thiserror::Error;

use super::AuthoredProject;
use crate::model::AttributeKeyword;
use crate::model::{
    Diagnostic, DiagnosticLevel, DomainAddress, IpLineConfiguration, IpServiceSecurity, Medium, MembershipRole,
    NetSecurityPolicy, ProductReference, ProjectDeviceId, SourceSpan,
};

#[derive(Debug)]
pub struct Download;

/// A project whose format-independent topology invariants hold.
/// Package-aware checks are added by the lowering layer after each exact
/// package catalogue leaf has been opened from the project-local store.
#[derive(Debug)]
pub struct ValidatedProject<'a, Purpose> {
    project: &'a AuthoredProject,
    diagnostics: Vec<Diagnostic>,
    _purpose: PhantomData<Purpose>,
}

impl<'a, Purpose> ValidatedProject<'a, Purpose> {
    pub fn project(&self) -> &'a AuthoredProject {
        self.project
    }

    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }
}

#[derive(Debug, Error)]
#[error("project validation failed")]
pub struct ValidationError {
    diagnostics: Vec<Diagnostic>,
}

impl ValidationError {
    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }
}

impl AuthoredProject {
    pub fn validate_download(&self) -> Result<ValidatedProject<'_, Download>, ValidationError> {
        let mut diagnostics = Vec::new();
        let mut addresses = BTreeMap::new();
        let mut serials = BTreeMap::new();
        let mut area_numbers = BTreeMap::new();
        let mut line_numbers = BTreeMap::new();

        // Domain addresses are shared by a complete open-medium line. Validate
        // them before individual devices so no compiler can accidentally fill
        // in a missing domain from one product's defaults.
        for area in &self.areas {
            if let Some(previous) = area_numbers.insert(area.number, area.span) {
                error(
                    &mut diagnostics,
                    area.span,
                    format!(
                        "area {} is declared more than once (the first declaration starts at byte {})",
                        area.number, previous.start
                    ),
                );
            }

            for line in &area.lines {
                if let Some(previous) = line_numbers.insert((area.number, line.number), line.span) {
                    error(
                        &mut diagnostics,
                        line.span,
                        format!(
                            "area {}, line {} is declared more than once (the first declaration starts at byte {})",
                            area.number, line.number, previous.start
                        ),
                    );
                }

                let place = format!("area {}, line {}", area.number, line.number);

                if let Some(problem) = domain_problem(line.medium, line.domain) {
                    error(&mut diagnostics, line.domain_span.unwrap_or(line.span), format!("{place}: {problem}"));
                }

                let mut numbers = BTreeSet::new();
                for segment in &line.segments {
                    let place = format!("{place}, segment {}", segment.number);

                    if !numbers.insert(segment.number) {
                        error(&mut diagnostics, segment.span, format!("{place} is declared more than once"));
                    }

                    if segment.medium == Medium::Ip {
                        error(&mut diagnostics, segment.span, format!("{place}: a sub-segment cannot be KNX/IP"));
                    }

                    if let Some(problem) = domain_problem(segment.medium, segment.domain) {
                        error(
                            &mut diagnostics,
                            segment.domain_span.unwrap_or(segment.span),
                            format!("{place}: {problem}"),
                        );
                    }

                    if let Some(coupler) = self.devices.get(&segment.coupler)
                        && let Some(address) = coupler.address
                        && (address.area(), address.line()) != (area.number, line.number)
                    {
                        error(
                            &mut diagnostics,
                            coupler.address_decl_span.unwrap_or(coupler.span),
                            format!("{place}: its coupler {address} is not on the line"),
                        );
                    }
                }

                match (line.medium, line.ip) {
                    (Medium::Ip, Some(_)) => {}
                    (Medium::Ip, None) => error(
                        &mut diagnostics,
                        line.span,
                        format!("IP area {}, line {} is missing project_installation_id", area.number, line.number),
                    ),
                    (_, Some(_)) => error(
                        &mut diagnostics,
                        line.span,
                        format!(
                            "area {}, line {} declares IP installation values on {:?}",
                            area.number, line.number, line.medium
                        ),
                    ),
                    (_, None) => {}
                }
            }
        }

        for function in self.functions.values() {
            for (point, span) in function.points.iter().zip(&function.point_spans) {
                if !self.nets.contains_key(&point.net) {
                    let message = format!("function `{}` refers to unknown net `{}`", function.id, point.net);
                    warning(&mut diagnostics, *span, message);
                }
            }
        }

        for device in self.devices.values() {
            // Where a device is in the building changes nothing it is
            // loaded with, so a place that does not exist stops no download.
            if let Some(location) = &device.location
                && !self.spaces.contains_key(location)
            {
                warning(
                    &mut diagnostics,
                    device.attributes.get(AttributeKeyword::Location).map_or(device.span, |spans| spans.value),
                    format!("device `{}` is in unknown space `{location}`", device.id),
                );
            }

            for (trade, span) in device.details.trades.iter().zip(&device.trade_spans) {
                if !self.trades.contains_key(trade) {
                    let message = format!("device `{}` is in unknown trade `{trade}`", device.id);
                    warning(&mut diagnostics, *span, message);
                }
            }
            for (net, span) in &device.interface_net_spans {
                if !self.nets.contains_key(net) {
                    let message = format!("an interface of device `{}` uses unknown net `{net}`", device.id);
                    error(&mut diagnostics, *span, message);
                }
            }

            let mut disabled_secure_nets = BTreeSet::new();
            let ProductReference::Package { catalog_item, .. } = &device.product;
            if catalog_item.is_empty() {
                error(&mut diagnostics, device.span, format!("device `{}` has an empty CatalogItem ID", device.id));
            }

            match device.address {
                Some(address) => {
                    if let Some(previous) = addresses.insert(address, &device.id) {
                        let message = format!("devices `{previous}` and `{}` both use {address}", device.id);
                        error(&mut diagnostics, device.span, message);
                    }
                }
                // The others can be loaded all the same.
                None if device.active => {
                    let message = format!("device `{}` has no address yet, so it cannot be loaded", device.id);
                    warning(&mut diagnostics, device.span, message);
                }
                None => {}
            }

            if let Some(serial) = device.serial
                && let Some(previous) = serials.insert(serial, &device.id)
            {
                error(
                    &mut diagnostics,
                    device.span,
                    format!("devices `{previous}` and `{}` have the same serial number", device.id),
                );
            }

            // A device has a KNX/IP side on a KNX/IP line, and the
            // coupler of a line below one has it there. Any other device
            // has one where its hardware says so (a KNXnet/IP interface on
            // twisted pair), which product-aware lowering checks: its IP
            // configuration is validated here all the same.
            let ip_line = self.ip_line_of(device);

            if let Some(ip) = &device.ip {
                if ip.multicast_ttl == 0 {
                    error(&mut diagnostics, device.span, format!("IP device `{}` uses multicast_ttl 0", device.id));
                }

                let mut additional = BTreeSet::new();
                for address in &ip.additional_individual_addresses {
                    if device.place.is_none_or(|at| (address.area(), address.line()) != (at.area, at.line)) {
                        error(
                            &mut diagnostics,
                            device.span,
                            format!("IP device `{}` additional address {address} is outside its area/line", device.id),
                        );
                    }

                    if Some(*address) == device.address || !additional.insert(*address) {
                        error(
                            &mut diagnostics,
                            device.span,
                            format!("IP device `{}` repeats individual address {address}", device.id),
                        );
                    }

                    if let Some(previous) = addresses.insert(*address, &device.id) {
                        error(
                            &mut diagnostics,
                            device.span,
                            format!(
                                "devices `{previous}` and `{}` both use additional individual address {address}",
                                device.id
                            ),
                        );
                    }
                }

                if let Some(security) = &ip.security {
                    // The IP Secure keys are written to a device only under
                    // its tool key: a secured service family needs Data
                    // Secure.
                    let secured = [security.routing, security.device_management, security.tunnelling]
                        .contains(&IpServiceSecurity::Secure);
                    if secured && !device.data_secure.is_enabled() {
                        error(
                            &mut diagnostics,
                            device.span,
                            format!(
                                "IP Secure device `{}` secures a KNXnet/IP service family, which needs `data_secure enabled`",
                                device.id
                            ),
                        );
                    }

                    let line = ip_line.and_then(|line| line.ip);
                    if line.is_some()
                        && (IpLineConfiguration::multicast_latency_tolerance_ms_of(line.as_ref())
                            != security.multicast_latency_tolerance_ms
                            || IpLineConfiguration::sync_latency_fraction_of(line.as_ref())
                                != security.sync_latency_fraction
                            || IpLineConfiguration::routing_of(line.as_ref()) != security.routing)
                    {
                        error(
                            &mut diagnostics,
                            device.span,
                            format!(
                                "IP Secure device `{}` routing or timing values disagree with its authored line",
                                device.id
                            ),
                        );
                    }

                    let needs_password = security.device_management == IpServiceSecurity::Secure
                        || security.tunnelling == IpServiceSecurity::Secure;

                    if needs_password && !ip.password_users.iter().any(|user| user.get() == 1) {
                        error(
                            &mut diagnostics,
                            device.span,
                            format!("IP Secure device `{}` is missing management password user 1", device.id),
                        );
                    }
                    for (index, user_id) in ip.password_users.iter().enumerate() {
                        let expected = u8::try_from(index + 1).ok();
                        if expected != Some(user_id.get()) {
                            error(
                                &mut diagnostics,
                                device.span,
                                format!("IP Secure device `{}` password users must be dense from user 1", device.id),
                            );
                            break;
                        }
                    }
                    let mut bindings = BTreeMap::new();
                    let mut address_indices = BTreeSet::new();
                    for binding in &security.tunnelling_users {
                        if let Some(previous) = bindings.insert(binding.user_id, binding.address_index) {
                            error(
                                &mut diagnostics,
                                device.span,
                                format!(
                                    "IP Secure device `{}` maps tunnelling user {} to both address indices {previous} and {}",
                                    device.id, binding.user_id, binding.address_index,
                                ),
                            );
                        }
                        if !address_indices.insert(binding.address_index) {
                            error(
                                &mut diagnostics,
                                device.span,
                                format!(
                                    "IP Secure device `{}` reuses tunnelling address index {}",
                                    device.id, binding.address_index
                                ),
                            );
                        }

                        // Index 0 is the primary address and index N the
                        // Nth `additional_address`. An index past the
                        // declared addresses names an empty slot, which no
                        // client can tunnel to.
                        if usize::from(binding.address_index) > ip.additional_individual_addresses.len() {
                            error(
                                &mut diagnostics,
                                device.span,
                                format!(
                                    "IP Secure device `{}` binds tunnelling user {} to address index {}, but declares only {} additional addresses",
                                    device.id,
                                    binding.user_id,
                                    binding.address_index,
                                    ip.additional_individual_addresses.len(),
                                ),
                            );
                        }

                        if !ip.password_users.contains(&binding.user_id) {
                            error(
                                &mut diagnostics,
                                device.span,
                                format!(
                                    "IP Secure device `{}` binds user {} without declaring its password hash",
                                    device.id, binding.user_id
                                ),
                            );
                        }
                    }
                }
            }
            // Whether IP state is tool-managed or product-owned comes from
            // ApplicationProgram/@IPConfig, which is unavailable at syntax
            // validation. Product-aware lowering requires this block for
            // Tool and forbids it for Custom.

            // A device without an address may turn out to be a coupler.
            if let Some(address) = device.address {
                let id = &device.id;
                let message = match (device.coupler_role(), device.routing) {
                    (Some(_), None) => {
                        Some(format!("topology coupler `{id}` at {address} is missing its explicit `routing` policy"))
                    }
                    (None, Some(_)) => Some(format!(
                        "device `{id}` at {address} declares `routing`, but only an address-zero topology coupler may do so"
                    )),
                    _ => None,
                };
                if let Some(message) = message {
                    error(&mut diagnostics, device.span, message);
                }
            }

            let mut parameter_ids = BTreeSet::new();
            for parameter in device.parameters.iter().chain(&device.inactive_parameters) {
                if !parameter_ids.insert(&parameter.id) {
                    error(
                        &mut diagnostics,
                        parameter.span,
                        format!("device `{}` assigns parameter `{}` more than once", device.id, parameter.id),
                    );
                }

                if !is_full_mtxml_parameter_id(&parameter.id) {
                    error(
                        &mut diagnostics,
                        parameter.span,
                        format!("device `{}` must use a full MTXML parameter ID, got `{}`", device.id, parameter.id),
                    );
                }
            }

            // An acknowledge slot is a net the device receives on an RF
            // line. Whether its product is an RF Multi device, and whether
            // its objects receive there, the product says; the client
            // checks that.
            if (!device.rf.ack_slots.is_empty() || device.rf.retransmitter || device.rf.slow_resender)
                && device.medium.is_some_and(|medium| medium != Medium::Rf)
            {
                error(
                    &mut diagnostics,
                    device.span,
                    format!("device `{}` declares RF settings but is not on an RF line", device.id),
                );
            }

            for net in device.rf.ack_slots.keys() {
                let received = device
                    .objects
                    .values()
                    .any(|object| object.memberships.iter().any(|membership| membership.net == *net));

                if !self.nets.contains_key(net) {
                    error(
                        &mut diagnostics,
                        device.span,
                        format!("device `{}` has an acknowledge slot for unknown net `{}`", device.id, net),
                    );
                } else if !received {
                    error(
                        &mut diagnostics,
                        device.span,
                        format!(
                            "device `{}` has an acknowledge slot for net `{}`, which none of its objects is on",
                            device.id, net
                        ),
                    );
                }
            }

            // Nothing else is checked of a hidden object before it is shown.
            for (id, object) in &device.inactive_objects {
                for membership in object.memberships.iter().filter(|it| !self.nets.contains_key(&it.net)) {
                    let message = format!(
                        "device `{}`, inactive object {id:?} refers to unknown net `{}`",
                        device.id, membership.net
                    );
                    error(&mut diagnostics, membership.span, message);
                }
            }

            for object in device.objects.values() {
                let primary_count =
                    object.memberships.iter().filter(|membership| membership.role == MembershipRole::Primary).count();

                if !object.memberships.is_empty() && primary_count != 1 {
                    error(
                        &mut diagnostics,
                        object.span,
                        format!(
                            "device `{}`, object {} has {} memberships but {primary_count} primary associations; exactly one is required",
                            device.id,
                            object.com_object,
                            object.memberships.len()
                        ),
                    );
                }

                let mut policies = BTreeSet::new();
                for membership in &object.memberships {
                    match self.nets.get(&membership.net) {
                        Some(net) => {
                            // An inactive device retains its links for later
                            // reactivation, but those links are not members of
                            // the currently deployable secure topology.
                            if device.active
                                && !device.data_secure.is_enabled()
                                && matches!(
                                    net.security,
                                    NetSecurityPolicy::Authentication
                                        | NetSecurityPolicy::AuthenticationConfidentiality
                                )
                                && disabled_secure_nets.insert(net.id.clone())
                            {
                                error(
                                    &mut diagnostics,
                                    membership.span,
                                    format!(
                                        "device `{}` has Data Secure disabled but is linked to secured net `{}`",
                                        device.id, net.id
                                    ),
                                );
                            }
                            if device.active {
                                policies.insert(
                                    self.effective_net_security(&net.id)
                                        .expect("the membership net was found in this project"),
                                );
                            } else if net.security != NetSecurityPolicy::Automatic {
                                policies.insert(net.security);
                            }
                        }
                        None => error(
                            &mut diagnostics,
                            membership.span,
                            format!(
                                "device `{}`, object {} refers to unknown net `{}`",
                                device.id, object.com_object, membership.net
                            ),
                        ),
                    }
                }
                if policies.len() > 1 {
                    error(
                        &mut diagnostics,
                        object.span,
                        format!(
                            "device `{}`, object {} belongs to nets with incompatible security policies; PID 61 is per object",
                            device.id, object.com_object
                        ),
                    );
                }

                // These checks use explicit overrides only. Effective
                // product/ref flags are checked again during lowering.
                //
                // There is none for flags of an object without links: it is
                // unlinked in the same way as one that the project leaves out.
                let flags = object.flags;
                if flags.read_on_init == Some(true) && flags.update == Some(false) {
                    warning(
                        &mut diagnostics,
                        object.span,
                        format!(
                            "device `{}`, object {} enables read-on-init while update is disabled; it cannot consume the response",
                            device.id, object.com_object
                        ),
                    );
                }
                let any_traffic = [flags.read, flags.write, flags.transmit, flags.update, flags.read_on_init]
                    .into_iter()
                    .any(|flag| flag == Some(true));
                if flags.communication == Some(false) && any_traffic {
                    warning(
                        &mut diagnostics,
                        object.span,
                        format!(
                            "device `{}`, object {} has traffic flags enabled while communication is disabled; those flags are inert",
                            device.id, object.com_object
                        ),
                    );
                }
            }
        }

        // A group address is one group on the bus, whatever nets the project
        // makes of it. Two would hold two keys and two policies for it.
        let mut group_addresses = BTreeMap::new();
        for net in self.nets.values() {
            if let Some(previous) = group_addresses.insert(net.address, &net.id) {
                error(
                    &mut diagnostics,
                    net.address_span,
                    format!("nets `{previous}` and `{}` both use {}", net.id, net.address),
                );
            }
        }

        for sender in self.external_senders.values() {
            if sender.nets.is_empty() {
                warning(
                    &mut diagnostics,
                    sender.span,
                    format!("external sender `{}` is not linked to any net", sender.id),
                );
            }
            for net in &sender.nets {
                match self.nets.get(net) {
                    None => error(
                        &mut diagnostics,
                        sender.span,
                        format!("external sender `{}` refers to unknown net `{net}`", sender.id),
                    ),
                    Some(net)
                        if !sender.data_secure.is_enabled()
                            && matches!(
                                net.security,
                                NetSecurityPolicy::Authentication | NetSecurityPolicy::AuthenticationConfidentiality
                            ) =>
                    {
                        error(
                            &mut diagnostics,
                            sender.span,
                            format!(
                                "external sender `{}` has Data Secure disabled but is linked to secured net `{}`",
                                sender.id, net.id
                            ),
                        );
                    }
                    Some(_) => {}
                }
            }
        }

        if diagnostics.iter().any(|diagnostic| diagnostic.level == DiagnosticLevel::Error) {
            Err(ValidationError { diagnostics })
        } else {
            Ok(ValidatedProject { project: self, diagnostics, _purpose: PhantomData })
        }
    }

    /// Candidate managed senders based solely on authored overrides.
    /// Product defaults are intentionally not guessed here.
    pub fn explicit_sender_devices(&self, net: &crate::model::NetId) -> BTreeSet<ProjectDeviceId> {
        self.devices
            .values()
            .filter(|device| device.active)
            .filter(|device| {
                device.objects.values().any(|object| {
                    let primary = object
                        .memberships
                        .iter()
                        .any(|membership| membership.role == MembershipRole::Primary && &membership.net == net);
                    let flags = object.flags;
                    primary
                        && flags.communication == Some(true)
                        && (flags.transmit == Some(true)
                            || flags.read == Some(true)
                            || flags.read_on_init == Some(true))
                })
            })
            .map(|device| device.id.clone())
            .collect()
    }

    pub fn secured_nets(&self) -> impl Iterator<Item = &crate::model::Net> {
        self.nets
            .values()
            .filter(|net| self.effective_net_security(&net.id).is_some_and(|policy| policy != NetSecurityPolicy::Plain))
    }
}

/// Project overrides use the exact configuration-value identity. Ordinary
/// products without a reference layer use a base `_P-`/`_UP-` ID. Dynamic
/// products use a `_R-` ParameterRef ID because several independent controls
/// may reuse one UI-only base parameter. Module values prefix that identity
/// with their concrete module instance and `::`.
fn is_full_mtxml_parameter_id(id: &str) -> bool {
    fn base(id: &str) -> bool {
        id.starts_with("M-")
            && ["_P-", "_UP-"].into_iter().any(|marker| {
                id.rsplit_once(marker)
                    .is_some_and(|(_, number)| !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()))
            })
    }

    fn reference(id: &str) -> bool {
        id.rsplit_once("_R-").is_some_and(|(base_id, number)| {
            base(base_id) && !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
        })
    }

    if let Some((instance, parameter)) = id.split_once("::") {
        !instance.is_empty()
            && instance.starts_with("M-")
            && instance.contains("_M-")
            && !parameter.contains("::")
            && (base(parameter) || reference(parameter))
    } else {
        base(id) || reference(id)
    }
}

/// What is wrong with a segment's domain address for its medium, if anything.
fn domain_problem(medium: Medium, domain: Option<DomainAddress>) -> Option<String> {
    let problem = match (medium, domain) {
        (Medium::Pl110, Some(DomainAddress::Pl(_))) => return None,
        (Medium::Pl110, None) => "PL110 is missing its domain number `domain`",
        (Medium::Rf, Some(DomainAddress::Rf(domain))) if domain != [0; 6] && domain != [0xff; 6] => return None,
        (Medium::Rf, Some(DomainAddress::Rf(_))) => "RF uses an uncommissioned all-zero or all-FF domain address",
        (Medium::Rf, None) => "RF is missing its 6-byte `domain`",
        (Medium::Ip, Some(DomainAddress::Ip(address))) if address[0] & 0xf0 == 0xe0 => return None,
        (Medium::Ip, Some(DomainAddress::Ip(_))) => "KNX/IP needs a multicast routing domain",
        (Medium::Ip, None) => "KNX/IP is missing its routing-multicast `domain`",
        (Medium::Tp1, None) => return None,
        (Medium::Tp1, Some(_)) => "TP1 cannot declare a domain address",
        (_, Some(_)) => "the domain address does not fit the medium",
    };

    Some(problem.to_owned())
}

fn error(diagnostics: &mut Vec<Diagnostic>, span: SourceSpan, message: String) {
    diagnostics.push(Diagnostic { level: DiagnosticLevel::Error, message, span });
}

fn warning(diagnostics: &mut Vec<Diagnostic>, span: SourceSpan, message: String) {
    diagnostics.push(Diagnostic { level: DiagnosticLevel::Warning, message, span });
}

#[cfg(test)]
mod tests {
    use crate::{AuthoredProject, DiagnosticLevel, ProductReference};

    const PRODUCT: &str = concat!(
        "product package:\"sha256:0000000000000000000000000000000000000000000000000000000000000000\" ",
        "catalog_item \"M-00FA_H-1_P-1_CI-1\"",
    );

    fn with_product(source: &str) -> String {
        source.replace("PRODUCT", PRODUCT)
    }

    fn project(object: &str) -> AuthoredProject {
        AuthoredProject::parse(with_product(&format!(
            "ga a = 1/0/1\nnet a : 1.001 {{ security plain }}\narea 1 x {{ line 1 x {{ medium tp1 device d {{ PRODUCT address 1.1.1 object 0 {{ {object} }} }} }} }}"
        )))
        .expect("project parses")
    }

    #[test]
    fn a_tunnelling_user_is_bound_only_to_a_declared_address() {
        let device = |index: u8| {
            AuthoredProject::parse(with_product(&format!(
                "area 1 x {{ line 1 x {{ medium tp1 device interface {{ PRODUCT address 1.1.1 data_secure enabled \
                 ip_assignment dhcp multicast_ttl 16 friendly_name \"Interface\" \
                 additional_address 1.1.2 \
                 ip_device_management secure ip_tunnelling secure \
                 ip_password_user 1 ip_password_user 2 ip_tunnelling_user 2 {index} }} }} }}"
            )))
            .expect("project parses")
        };

        // Index 0 is the primary address and index 1 the one additional
        // address; index 2 names a slot the project leaves empty.
        device(0).validate_download().expect("the primary address is declared");
        device(1).validate_download().expect("the first additional address is declared");

        let error = device(2).validate_download().expect_err("an empty slot is refused");

        assert!(error.diagnostics().iter().any(|diagnostic| diagnostic.message.contains("address index 2")));
    }

    #[test]
    fn inactive_devices_do_not_participate_in_download_validation() {
        let source = "ga a = 1/0/1\nnet a : 1.001 { security authentication_confidentiality }\narea 1 x { line 1 x { medium tp1 device active { PRODUCT address 1.1.1 data_secure enabled object 0 { on a } } device parked { active false PRODUCT address 1.1.2 data_secure disabled object 0 { on a } } } }";
        let project = AuthoredProject::parse(with_product(source)).expect("project parses");

        project.validate_download().expect("parked secure-topology conflicts are ignored");
    }

    #[test]
    fn validation_rejects_an_empty_catalog_item_after_model_mutation() {
        let mut project = project("on a");
        let ProductReference::Package { catalog_item, .. } =
            &mut project.devices.values_mut().next().expect("project has a device").product;
        catalog_item.clear();

        let error = project.validate_download().expect_err("empty CatalogItem is rejected");

        assert!(error.diagnostics().iter().any(|diagnostic| diagnostic.message.contains("empty CatalogItem")));
    }

    #[test]
    fn full_union_parameter_ids_are_valid_project_overrides() {
        let source = "area 1 x { line 1 x { medium tp1 device d { PRODUCT address 1.1.1 param \"M-0083_A-0095-15-B3F0_UP-570\" = 4 } } }";
        AuthoredProject::parse(with_product(source))
            .expect("union-parameter project parses")
            .validate_download()
            .expect("full union parameter ID validates");
    }

    #[test]
    fn parameter_ref_ids_are_configuration_value_ids() {
        let source = "area 1 x { line 1 x { medium tp1 device d { PRODUCT address 1.1.1 param \"M-0083_A-0095-15-B3F0_UP-570_R-2731\" = 4 } } }";
        AuthoredProject::parse(with_product(source))
            .expect("parameter-ref-shaped project parses")
            .validate_download()
            .expect("a ParameterRef is an exact configuration identity");
    }

    #[test]
    fn module_parameter_ids_are_configuration_value_ids() {
        let source = "area 1 x { line 1 x { medium tp1 device d { PRODUCT address 1.1.1 param \"M-0083_A-018C-23-81D7_MD-2_M-2@M-0083_A-018C-23-81D7_X-3[0000000001]::M-0083_A-018C-23-81D7_MD-2_P-1\" = 4 } } }";
        AuthoredProject::parse(with_product(source))
            .expect("module-parameter project parses")
            .validate_download()
            .expect("a concrete module parameter is an exact configuration identity");
    }

    /// The IP Secure keys go to a device only under its tool key: securing
    /// a KNXnet/IP service family needs Data Secure, an all-plain policy
    /// does not.
    #[test]
    fn a_secured_service_family_needs_data_secure() {
        let interface = |data_secure: &str, tunnelling: &str| {
            let source = format!(
                "area 1 x {{ line 1 x {{ medium tp1 device d {{ PRODUCT address 1.1.1 data_secure {data_secure} \
                 ip_assignment dhcp multicast_ttl 32 friendly_name \"Interface\" additional_address 1.1.2 \
                 ip_device_management {tunnelling} ip_tunnelling {tunnelling} \
                 ip_password_user 1 ip_password_user 2 ip_tunnelling_user 2 1 }} }} }}"
            );
            let project = AuthoredProject::parse(with_product(&source)).expect("project parses");

            project.validate_download().map(|_| ()).map_err(|error| {
                error.diagnostics().iter().map(|diagnostic| diagnostic.message.clone()).collect::<Vec<_>>()
            })
        };

        let error = interface("disabled", "secure").expect_err("IP Secure without Data Secure is refused");
        assert!(error.iter().any(|message| message.contains("needs `data_secure enabled`")), "{error:?}");

        interface("enabled", "secure").expect("IP Secure under Data Secure validates");
        interface("disabled", "plain").expect("an all-plain policy needs no Data Secure");
    }

    #[test]
    fn memberships_require_one_primary() {
        let error = project("also on a").validate_download().expect_err("additional-only object is rejected");
        assert!(error.diagnostics().iter().any(|diagnostic| diagnostic.message.contains("exactly one")));
    }

    #[test]
    fn disabled_device_rejects_primary_secure_membership() {
        let source = "ga a = 1/0/1\nnet a : 1.001 { security authentication_confidentiality }\narea 1 x { line 1 x { medium tp1 device d { PRODUCT address 1.1.1 object 0 { on a } } } }";
        let error = AuthoredProject::parse(with_product(source))
            .expect("project parses")
            .validate_download()
            .expect_err("disabled device is rejected");
        assert!(error.diagnostics().iter().any(|diagnostic| {
            diagnostic.message.contains("Data Secure disabled") && diagnostic.message.contains("net `a`")
        }));
    }

    #[test]
    fn disabled_device_rejects_additional_secure_membership() {
        let source = "ga plain = 1/0/1\nga secure = 1/0/2\nnet plain : 1.001 { security plain }\nnet secure : 1.001 { security authentication }\narea 1 x { line 1 x { medium tp1 device d { PRODUCT address 1.1.1 object 0 { on plain also on secure } } } }";
        let error = AuthoredProject::parse(with_product(source))
            .expect("project parses")
            .validate_download()
            .expect_err("secure additional membership is rejected");
        assert!(error.diagnostics().iter().any(|diagnostic| diagnostic.message.contains("net `secure`")));
    }

    #[test]
    fn enabled_device_accepts_explicit_secure_membership() {
        let source = "ga a = 1/0/1\nnet a : 1.001 { security authentication_confidentiality }\narea 1 x { line 1 x { medium tp1 device d { PRODUCT address 1.1.1 data_secure enabled object 0 { on a } } } }";
        AuthoredProject::parse(with_product(source))
            .expect("project parses")
            .validate_download()
            .expect("enabled device is accepted");
    }

    #[test]
    fn one_object_cannot_mix_plain_and_secure_memberships() {
        let source = "ga plain = 1/0/1\nga secure = 1/0/2\nnet plain : 1.001 { security plain }\nnet secure : 1.001 { security authentication_confidentiality }\narea 1 x { line 1 x { medium tp1 device d { PRODUCT address 1.1.1 data_secure enabled object 0 { on plain also on secure } } } }";
        let error = AuthoredProject::parse(with_product(source))
            .expect("project parses")
            .validate_download()
            .expect_err("mixed object protection is rejected");
        assert!(error.diagnostics().iter().any(|diagnostic| diagnostic.message.contains("PID 61 is per object")));
    }

    #[test]
    fn secure_net_rejects_one_plain_member_among_secure_devices() {
        let source = "ga a = 1/0/1\nnet a : 1.001 { security authentication_confidentiality }\narea 1 x { line 1 x { medium tp1 device secure { PRODUCT address 1.1.1 data_secure enabled object 0 { on a } } device plain { PRODUCT address 1.1.2 data_secure disabled object 0 { on a } } } }";
        let error = AuthoredProject::parse(with_product(source))
            .expect("project parses")
            .validate_download()
            .expect_err("plain member is rejected");
        assert!(error.diagnostics().iter().any(|diagnostic| {
            diagnostic.message.contains("device `plain`") && diagnostic.message.contains("Data Secure disabled")
        }));
        assert!(!error.diagnostics().iter().any(
            |diagnostic| diagnostic.message.contains("device `secure`") && diagnostic.message.contains("disabled")
        ));
    }

    #[test]
    fn secure_net_rejects_a_plain_external_sender() {
        let source = "ga a = 1/0/1\nnet a : 1.001 { security authentication }\nexternal_sender legacy { address 1.1.250 data_secure disabled on a }\narea 1 x { line 1 x { medium tp1 device d { PRODUCT address 1.1.1 data_secure enabled object 0 { on a } } } }";
        let error = AuthoredProject::parse(with_product(source))
            .expect("project parses")
            .validate_download()
            .expect_err("plain external sender is rejected");
        assert!(error.diagnostics().iter().any(|diagnostic| {
            diagnostic.message.contains("external sender `legacy`")
                && diagnostic.message.contains("Data Secure disabled")
        }));
    }

    #[test]
    fn automatic_security_requires_every_active_participant_to_be_secure() {
        let all_secure = AuthoredProject::parse(with_product(
            "ga a = 1/0/1\nnet a : 1.001 { security automatic }\narea 1 x { line 1 x { medium tp1 device first { PRODUCT address 1.1.1 data_secure enabled object 0 { on a } } device second { PRODUCT address 1.1.2 data_secure enabled object 0 { on a } } device parked { active false PRODUCT address 1.1.3 data_secure disabled object 0 { on a } } } }",
        ))
        .expect("secure automatic project parses");
        assert_eq!(
            all_secure.effective_net_security(&crate::NetId::new("a").expect("literal is an identifier")),
            Some(crate::NetSecurityPolicy::AuthenticationConfidentiality),
        );

        let insecure_device = AuthoredProject::parse(with_product(
            "ga a = 1/0/1\nnet a : 1.001 { security automatic }\narea 1 x { line 1 x { medium tp1 device secure { PRODUCT address 1.1.1 data_secure enabled object 0 { on a } } device legacy { PRODUCT address 1.1.2 data_secure disabled object 0 { on a } } } }",
        ))
        .expect("mixed automatic project parses");
        assert_eq!(
            insecure_device.effective_net_security(&crate::NetId::new("a").expect("literal is an identifier")),
            Some(crate::NetSecurityPolicy::Plain),
        );

        let insecure_external = AuthoredProject::parse(with_product(
            "ga a = 1/0/1\nnet a : 1.001 { security automatic }\nexternal_sender legacy { address 1.1.250 data_secure disabled on a }\narea 1 x { line 1 x { medium tp1 device secure { PRODUCT address 1.1.1 data_secure enabled object 0 { on a } } } }",
        ))
        .expect("external-sender automatic project parses");
        assert_eq!(
            insecure_external.effective_net_security(&crate::NetId::new("a").expect("literal is an identifier")),
            Some(crate::NetSecurityPolicy::Plain),
        );
    }

    #[test]
    fn effective_automatic_policy_participates_in_object_compatibility() {
        let source = "ga plain = 1/0/1\nga automatic = 1/0/2\nnet plain : 1.001 { security plain }\nnet automatic : 1.001 { security automatic }\narea 1 x { line 1 x { medium tp1 device d { PRODUCT address 1.1.1 data_secure enabled object 0 { on plain also on automatic } } } }";
        let error = AuthoredProject::parse(with_product(source))
            .expect("project parses")
            .validate_download()
            .expect_err("plain and effectively secure memberships conflict");

        assert!(error.diagnostics().iter().any(|diagnostic| diagnostic.message.contains("PID 61 is per object")));
    }

    #[test]
    fn write_and_update_do_not_make_a_sender() {
        let project = project("on a flags { communication true write true update true }");
        project.validate_download().expect("project validates");
        assert!(project.explicit_sender_devices(&crate::NetId::new("a").expect("literal is an identifier")).is_empty());
    }

    #[test]
    fn an_object_without_links_can_have_any_flags() {
        let project = project("flags { read true transmit true read_on_init true }");
        project.validate_download().expect("nothing is linked, so nothing is sent");
    }

    #[test]
    fn inert_flags_are_a_warning_not_an_error() {
        let project = project("on a flags { communication false transmit true }");
        let validated = project.validate_download().expect("project validates with warning");
        assert!(validated.diagnostics().iter().any(|diagnostic| diagnostic.level == DiagnosticLevel::Warning));
    }

    #[test]
    fn rf_lines_require_a_valid_domain() {
        let rf = AuthoredProject::parse(with_product(
            "area 1 a { line 1 l { medium rf domain \"00:FA:12:34:56:78\" device first { PRODUCT address 1.1.1 } device second { PRODUCT address 1.1.2 } } }",
        ))
        .expect("RF project parses");
        rf.validate_download().expect("an RF line with a domain validates");

        for (source, expected) in [
            ("area 1 a { line 1 l { medium rf device d { PRODUCT address 1.1.1 } } }", "missing its 6-byte `domain`"),
            (
                "area 1 a { line 1 l { medium rf domain \"00:00:00:00:00:00\" device d { PRODUCT address 1.1.1 } } }",
                "uncommissioned all-zero or all-FF domain",
            ),
            (
                "area 1 a { line 1 l { medium rf domain \"FF:FF:FF:FF:FF:FF\" device d { PRODUCT address 1.1.1 } } }",
                "uncommissioned all-zero or all-FF domain",
            ),
        ] {
            let error = AuthoredProject::parse(with_product(source))
                .expect("project parses before semantic validation")
                .validate_download()
                .expect_err("incomplete or mismatched topology is rejected");

            assert!(error.diagnostics().iter().any(|diagnostic| diagnostic.message.contains(expected)));
        }
    }

    #[test]
    fn closed_medium_lines_reject_a_domain() {
        let domain_error = AuthoredProject::parse(with_product(
            "area 1 a { line 1 l { medium tp1 domain \"00:FA:12:34:56:78\" device d { PRODUCT address 1.1.1 } } }",
        ))
        .expect_err("TP1 domain syntax is rejected before semantic validation");

        assert!(domain_error.message.contains("TP1 lines cannot declare a domain address"));
    }

    #[test]
    fn routing_is_required_exactly_on_address_zero_couplers() {
        let valid = AuthoredProject::parse(with_product(
            "area 1 a { line 1 l { medium tp1 device c { PRODUCT address 1.1.0 routing filter } } }",
        ))
        .expect("coupler parses");
        valid.validate_download().expect("explicit coupler routing validates");

        let missing = AuthoredProject::parse(with_product(
            "area 1 a { line 1 l { medium tp1 device c { PRODUCT address 1.1.0 } } }",
        ))
        .expect("coupler parses");
        let error = missing.validate_download().expect_err("implicit coupler routing is rejected");
        assert!(error.diagnostics().iter().any(|diagnostic| diagnostic.message.contains("missing its explicit")));

        let ordinary = AuthoredProject::parse(with_product(
            "area 1 a { line 1 l { medium tp1 device d { PRODUCT address 1.1.1 routing filter } } }",
        ))
        .expect("ordinary device parses");
        let error = ordinary.validate_download().expect_err("ordinary routing policy is rejected");
        assert!(error.diagnostics().iter().any(|diagnostic| diagnostic.message.contains("only an address-zero")));
    }
}
