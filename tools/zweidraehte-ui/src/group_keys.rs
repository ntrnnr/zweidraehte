//! New keys for group addresses that are in use, and what has to follow.
//!
//! A device has one key for each group address. It cannot understand the old and
//! the new one at a time, so a change cuts it off from the others until all of
//! them are programmed. Whoever asks for new keys is told that beforehand, and
//! who else has to get them, and the devices are programmed right away.

use std::collections::BTreeSet;

use zweidraehte_editor::worker::ProgrammingOperation;
use zweidraehte_editor::{Session, error_message};
use zweidraehte_project::{NetId, NetSecurityPolicy, ProjectDeviceId};

use crate::contents::range_holds;
use crate::dialog::{Question, Reason};
use crate::language::texts;
use crate::navigation::Item;
use crate::operations::{Command, Task, label_of_device};

/// The secured group addresses that `items` are or contain.
pub fn secured_nets(session: &Session, items: &[Item]) -> BTreeSet<NetId> {
    let project = session.editor().project();
    let is_meant = |id: &NetId| {
        items.iter().any(|item| match item {
            Item::Project => true,
            Item::Range(range) => project.nets.get(id).is_some_and(|net| range_holds(*range, net.address)),
            Item::Net(net) => net == id,
            _ => false,
        })
    };

    project.nets.keys().filter(|id| is_meant(id) && is_secured(session, id)).cloned().collect()
}

pub fn is_secured(session: &Session, net: &NetId) -> bool {
    matches!(
        session.editor().project().effective_net_security(net),
        Some(NetSecurityPolicy::Authentication | NetSecurityPolicy::AuthenticationConfidentiality)
    )
}

/// What new keys for some group addresses lead to.
pub struct Consequences {
    /// Programs the devices that can be programmed. `None` without one.
    pub command: Option<Command>,
    reasons: Vec<Reason>,
}

impl Consequences {
    pub fn of(session: &Session, nets: &BTreeSet<NetId>) -> Result<Self, String> {
        let project = session.editor().project();
        let holders = session.editor().group_key_holders(nets).map_err(|error| error_message(&error))?;

        let devices = |ids: &mut dyn Iterator<Item = &ProjectDeviceId>| -> Vec<String> {
            ids.map(|id| label_of_device(project, id)).collect()
        };
        let senders = holders.senders.iter().map(|id| {
            let sender = project.external_senders.values().find(|sender| sender.id == *id);
            sender.map_or_else(|| id.clone(), |sender| format!("{} {id}", sender.address))
        });

        let reasons = [
            (texts().programs_new_keys, devices(&mut holders.devices.iter())),
            (texts().new_keys_wait, devices(&mut holders.unprogrammed.iter())),
            (texts().new_keys_by_keyring, devices(&mut holders.interfaces.iter())),
            (texts().new_keys_by_hand, senders.collect()),
        ];
        let reasons = reasons.into_iter().filter(|(_, list)| !list.is_empty());
        let reasons = reasons.map(|(text, list)| Reason { text: text.to_owned(), list }).collect();

        let program = Task::Program(ProgrammingOperation::Partial);
        let command = (!holders.devices.is_empty()).then_some(Command::Devices(program, holders.devices));

        Ok(Self { command, reasons })
    }

    /// The question before `count` keys are replaced with random ones.
    pub fn before(self, count: usize) -> Question {
        let yes = if self.command.is_some() { texts().replace_and_program } else { texts().replace };
        let first = Reason { text: (texts().makes_new_group_keys)(count), list: Vec::new() };

        Question {
            title: texts().replaces_group_keys.to_owned(),
            reasons: std::iter::once(first).chain(self.reasons).collect(),
            yes,
        }
    }

    /// The question after a key was replaced by hand.
    pub fn after(self) -> Question {
        Question { title: texts().programs_new_key.to_owned(), reasons: self.reasons, yes: texts().program }
    }
}
