//! What an edit does to Data Secure, and what the user is told of it.
//!
//! A group address with an automatic policy is secured while every device on
//! it uses Data Secure. One link can therefore take the protection away from
//! devices that nobody is looking at, and that is asked about first. What no
//! device could be programmed with is refused instead.

use std::collections::BTreeSet;

use zweidraehte_editor::Session;
use zweidraehte_project::{AuthoredProject, DataSecureMode, ProjectDeviceId, SecurityEdit, SecurityEffect};
use zweidraehte_proto::address::GroupAddress;

use crate::contents::{label_of, linked_nets, name_or};
use crate::language::texts;
use crate::navigation::Item;
use crate::properties::{Change, TextField, parse_addresses};

/// How many group addresses a question or a message names.
const NAMED: usize = 5;

/// What there is to say about one edit.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Assessment {
    /// Why the edit is not made.
    pub refusal: Option<String>,
    /// What the user has to agree to first.
    pub question: Option<String>,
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
            let effect =
                project.security_effect(&SecurityEdit::Links { device, object: *number, addresses: &addresses });
            let mut said = describe(session, &effect, Some(device));

            // Only a new link is refused. To take one away can be the first
            // of the steps that mend the rest.
            if addresses.iter().any(|address| !linked.contains(address)) {
                said.refusal = said.problem.take();
            } else {
                said.problem = said.problem.map(|problem| (texts().cannot_be_saved)(&problem));
            }

            said
        }

        (Item::Device(device), Change::DataSecure(on)) => {
            let mode = if *on { DataSecureMode::Enabled } else { DataSecureMode::Disabled };
            let effect = project.security_effect(&SecurityEdit::DataSecure { device, mode });

            to_mend(describe(session, &effect, Some(device)))
        }

        (Item::Net(net), Change::Security(policy)) => {
            let effect = project.security_effect(&SecurityEdit::Policy { net, policy: *policy });

            to_mend(describe(session, &effect, None))
        }

        _ => Assessment::default(),
    }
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

    Assessment {
        refusal: None,
        question: names(project, &effect.opened)
            .map(|nets| (texts().opens_nets)(&nets, &device.map(device_name).unwrap_or_default())),
        problem: unprotected.or(mixed),
        notice: names(project, &effect.secured).map(|nets| (texts().secures_nets)(&nets)),
    }
}

fn net_name(project: &AuthoredProject, address: GroupAddress) -> String {
    let net = project.nets.values().find(|net| net.address == address);

    net.map_or_else(|| address.to_string(), |net| format!("{address} {}", name_or(&net.labels, net.id.as_str())))
}

fn names(project: &AuthoredProject, addresses: &BTreeSet<GroupAddress>) -> Option<String> {
    let named: Vec<_> = addresses.iter().take(NAMED).map(|address| net_name(project, *address)).collect();
    let more = addresses.len() - named.len();

    match (named.is_empty(), more) {
        (true, _) => None,
        (false, 0) => Some(named.join(", ")),
        (false, more) => Some((texts().and_more)(&named.join(", "), more)),
    }
}
