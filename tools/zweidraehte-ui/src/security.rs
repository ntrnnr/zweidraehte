//! What an edit does to Data Secure, and what the user is told of it.
//!
//! A group address with an automatic policy is secured while every device on
//! it uses Data Secure. One link can therefore take the protection away from
//! devices that nobody is looking at, and that is asked about first. So is a
//! link that only works once other addresses give up their protection as well.
//! What no device could be programmed with is refused instead.
//!
//! The one other edit that is asked about, a new number for a line or an area,
//! comes through here as well.

use std::collections::BTreeSet;

use zweidraehte_editor::Session;
use zweidraehte_project::{
    AuthoredProject, DataSecureMode, IpServiceSecurity, ProjectDevice, ProjectDeviceId, SecurityEdit, SecurityEffect,
    SegmentRef,
};
use zweidraehte_proto::address::GroupAddress;

use crate::contents::{label_of, linked_nets, name_or};
use crate::dialog::{Question, Reason};
use crate::language::texts;
use crate::navigation::Item;
use crate::network::secured_services;
use crate::properties::{Change, TextField, parse_addresses};
use crate::renumber;

/// How many group addresses a message names.
const NAMED: usize = 5;

/// What there is to say about one edit.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Assessment {
    /// Why the edit is not made.
    pub refusal: Option<String>,
    /// What the user has to agree to first.
    pub question: Option<Question>,
    /// The group addresses to switch the protection off for with the edit,
    /// which the question names.
    pub to_open: BTreeSet<GroupAddress>,
    /// What has to be mended after the edit, before the project can be saved.
    pub problem: Option<String>,
    /// What is good to know after it.
    pub notice: Option<String>,
}

pub fn assess(session: &Session, item: &Item, change: &Change) -> Assessment {
    let project = session.editor().project();

    match (item, change) {
        (Item::Object(device, number), _) => {
            let linked: Vec<GroupAddress> = project
                .devices
                .get(device)
                .map(|device| linked_nets(project, device, *number).iter().map(|net| net.address).collect())
                .unwrap_or_default();

            let addresses = match change {
                Change::Link(address) => linked.iter().copied().chain([*address]).collect(),
                Change::Unlink(nets) => {
                    let gone: BTreeSet<_> =
                        nets.iter().filter_map(|net| project.nets.get(net)).map(|net| net.address).collect();
                    linked.iter().copied().filter(|address| !gone.contains(address)).collect()
                }
                // Where one is no address, that is what is said.
                Change::Text(TextField::GroupAddresses, text) => match parse_addresses(text) {
                    Ok(addresses) => addresses,
                    Err(_) => return Assessment::default(),
                },
                _ => return Assessment::default(),
            };
            let mut effect =
                project.security_effect(&SecurityEdit::Links { device, object: *number, addresses: &addresses });

            // Only a new link has to fit at once. To take one away can be the
            // first of the steps that mend the rest.
            if addresses.iter().all(|address| linked.contains(address)) {
                return to_mend(describe(session, &effect, Some(device)));
            }

            // It may do so if other addresses give up their protection, which
            // is not done without asking.
            let to_open = std::mem::take(&mut effect.to_open);
            if !effect.unprotected.is_empty() || to_open.is_empty() {
                let mut said = describe(session, &effect, Some(device));
                said.refusal = said.problem.take();

                return said;
            }

            effect.mixed.clear();
            effect.secured.retain(|address| !to_open.contains(address));
            let mut said = describe(session, &effect, Some(device));

            let switched = Reason { text: texts().switches_nets_off.to_owned(), list: net_names(project, &to_open) };
            said.question.get_or_insert_with(|| unprotect(Vec::new())).reasons.push(switched);
            said.to_open = to_open;

            said
        }

        (Item::Device(id), Change::DataSecure(on)) => {
            let mode = if *on { DataSecureMode::Enabled } else { DataSecureMode::Disabled };
            let effect = project.security_effect(&SecurityEdit::DataSecure { device: id, mode });
            let said = to_mend(describe(session, &effect, Some(id)));

            match project.devices.get(id).filter(|_| !on) {
                Some(device) => without_ip_secure(device, said),
                None => said,
            }
        }

        // The keys of KNX IP Secure are only written to a device with Data
        // Secure.
        (Item::Device(id), Change::SecureService(_, true)) => {
            let device = project.devices.get(id).filter(|device| !device.data_secure.is_enabled());

            refuse(device.map(|_| texts().ip_secure_needs_data_secure.to_owned()))
        }

        (Item::Segment(at), Change::SecureRouting(true)) => {
            let unable = routers_without_data_secure(project, *at);

            refuse((!unable.is_empty()).then(|| (texts().routers_need_data_secure)(&unable.join(", "))))
        }

        (_, Change::Text(TextField::Number, text)) => {
            Assessment { question: renumber::question(session, item, text), ..Assessment::default() }
        }

        (Item::Net(net), Change::Security(policy)) => {
            let effect = project.security_effect(&SecurityEdit::Policy { net, policy: *policy });

            to_mend(describe(session, &effect, None))
        }

        _ => Assessment::default(),
    }
}

fn refuse(refusal: Option<String>) -> Assessment {
    Assessment { refusal, ..Assessment::default() }
}

/// What else is lost when `device` stops using Data Secure: `said` is about
/// its group addresses.
fn without_ip_secure(device: &ProjectDevice, mut said: Assessment) -> Assessment {
    let Some(ip) = &device.ip else { return said };

    // That is up to the line, and the device would no longer be heard on it.
    if ip.security.as_ref().is_some_and(|security| security.routing == IpServiceSecurity::Secure) {
        return refuse(Some(texts().line_routes_securely.to_owned()));
    }

    let services: Vec<_> = secured_services(ip).into_iter().map(|service| service.label().to_owned()).collect();
    if !services.is_empty() {
        let question = said.question.get_or_insert_with(|| unprotect(Vec::new()));
        question.title = texts().stop_encrypting.to_owned();
        question.reasons.push(Reason { text: texts().opens_services.to_owned(), list: services });
    }

    said
}

/// The devices with KNX IP Secure on a line that cannot route securely.
fn routers_without_data_secure(project: &AuthoredProject, at: SegmentRef) -> Vec<String> {
    let is_on_line = |device: &&ProjectDevice| {
        project.ip_line_of(device).is_some_and(|line| (line.area, line.line) == (at.area, at.line))
    };
    let has_ip_secure = |device: &&ProjectDevice| device.ip.as_ref().is_some_and(|ip| ip.security.is_some());

    project
        .devices
        .values()
        .filter(|device| device.active && !device.data_secure.is_enabled())
        .filter(has_ip_secure)
        .filter(is_on_line)
        .map(|device| name_or(&device.labels, device.id.as_str()).to_owned())
        .collect()
}

/// What to say after several edits that were assessed one by one, now that the
/// project is no longer `before`. What one of them broke, a later one may have
/// mended. What lost its protection is not said again, since the user was asked.
pub fn assess_all(session: &Session, before: &AuthoredProject) -> Assessment {
    let effect = session.editor().project().security_change_since(before);
    let said = to_mend(describe(session, &effect, None));

    Assessment { question: None, ..said }
}

/// What to say after a step that is made without a question, such as undo, now
/// that the project is no longer `before`.
pub fn assess_step(session: &Session, before: &AuthoredProject) -> Assessment {
    let project = session.editor().project();
    let effect = project.security_change_since(before);

    let mut said = assess_all(session, before);
    let opened = names(project, &effect.opened).map(|nets| (texts().opened_nets)(&nets));
    said.problem = match (opened, said.problem) {
        (Some(opened), Some(problem)) => Some(format!("{opened}\n{problem}")),
        (opened, problem) => opened.or(problem),
    };

    said
}

/// The question whether group addresses may lose their protection.
fn unprotect(reasons: Vec<Reason>) -> Question {
    Question { title: texts().stop_securing.to_owned(), reasons, yes: texts().go_on_unsecured }
}

/// Policies and devices are switched one at a time, so the project has to go
/// through states that cannot be programmed.
fn to_mend(mut said: Assessment) -> Assessment {
    said.problem = said.problem.map(|problem| (texts().cannot_be_saved)(&problem));
    said
}

/// `device` is the one that is edited, and so the one without Data Secure
/// where a group address loses its protection.
fn describe(session: &Session, effect: &SecurityEffect, device: Option<&ProjectDeviceId>) -> Assessment {
    let project = session.editor().project();
    let device_name = |id: &ProjectDeviceId| match project.devices.get(id) {
        Some(device) => name_or(&device.labels, id.as_str()).to_owned(),
        None => id.to_string(),
    };

    // One that is wrong is enough to look into.
    let unprotected = effect
        .unprotected
        .first()
        .map(|(device, address)| (texts().needs_data_secure)(&net_name(project, *address), &device_name(device)));
    let mixed = effect.mixed.first().map(|(device, number)| {
        let object = label_of(session, &Item::Object(device.clone(), *number)).1;
        (texts().mixed_object)(object.trim(), &device_name(device))
    });

    let opened = (!effect.opened.is_empty()).then(|| {
        let text = (texts().opens_nets)(&device.map(device_name).unwrap_or_default());

        unprotect(vec![Reason { text, list: net_names(project, &effect.opened) }])
    });

    Assessment {
        refusal: None,
        question: opened,
        to_open: BTreeSet::new(),
        problem: unprotected.or(mixed),
        notice: names(project, &effect.secured).map(|nets| (texts().secures_nets)(&nets)),
    }
}

fn net_name(project: &AuthoredProject, address: GroupAddress) -> String {
    let net = project.nets.values().find(|net| net.address == address);

    net.map_or_else(|| address.to_string(), |net| format!("{address} {}", name_or(&net.labels, net.id.as_str())))
}

fn net_names(project: &AuthoredProject, addresses: &BTreeSet<GroupAddress>) -> Vec<String> {
    addresses.iter().map(|address| net_name(project, *address)).collect()
}

/// The first of `addresses` in one line, and how many more there are.
fn names(project: &AuthoredProject, addresses: &BTreeSet<GroupAddress>) -> Option<String> {
    let mut named = net_names(project, addresses);
    let more = named.len().saturating_sub(NAMED);
    named.truncate(NAMED);

    match (named.is_empty(), more) {
        (true, _) => None,
        (false, 0) => Some(named.join(", ")),
        (false, more) => Some((texts().and_more)(&named.join(", "), more)),
    }
}
