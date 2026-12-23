//! Undo and redo as older texts of the project.
//!
//! A step is the whole source, which is small next to a product and needs
//! no inverse of any edit. What does not belong to the edits is kept out of
//! them: a serial number an operation has stored since is put into an older
//! text before that is shown again.

use std::collections::VecDeque;

use zweidraehte_project::AuthoredProject;

use super::{Follow, ProjectEditor, SerialUpdates};
use crate::Result;

/// How many edits can be undone.
const LIMIT: usize = 100;

/// The draft before or after an edit.
pub(super) struct Step {
    /// The edit between this draft and its neighbour.
    label: String,
    source: String,
    /// How many of [`History::serials`] the source has already.
    serials: usize,
}

#[derive(Default)]
pub(super) struct History {
    undo: VecDeque<Step>,
    redo: Vec<Step>,
    /// What the operations of this session stored, oldest first.
    serials: Vec<SerialUpdates>,
}

impl History {
    pub(super) fn record(&mut self, step: Step) {
        if self.undo.len() == LIMIT {
            self.undo.pop_front();
        }

        self.undo.push_back(step);
        self.redo.clear();
    }

    pub(super) fn learn(&mut self, updates: SerialUpdates) {
        self.serials.push(updates);
    }
}

/// `project` with the serial numbers of `updates`. A device the draft has
/// deleted in the meantime needs none.
pub(super) fn with_serials(project: &AuthoredProject, updates: &SerialUpdates) -> Result<AuthoredProject> {
    let mut project = project.clone();

    for (id, serial) in updates {
        if project.devices.contains_key(id) {
            project = project.reparse(project.render_device_serial_update(id, *serial)?)?;
        }
    }

    Ok(project)
}

impl ProjectEditor {
    pub(super) fn step(&self, label: String) -> Step {
        Step { label, source: self.draft.source().to_owned(), serials: self.history.serials.len() }
    }

    /// The edit [`Self::undo`] takes back.
    pub fn undo_label(&self) -> Option<&str> {
        self.history.undo.back().map(|step| step.label.as_str())
    }

    /// The edit [`Self::redo`] makes again.
    pub fn redo_label(&self) -> Option<&str> {
        self.history.redo.last().map(|step| step.label.as_str())
    }

    /// Take back the last edit and return its label; `None` where there is
    /// none. A device that the older draft does not have is closed.
    pub fn undo(&mut self) -> Result<Option<String>> {
        let Some(step) = self.history.undo.pop_back() else { return Ok(None) };
        let label = step.label.clone();
        let current = self.step(label.clone());

        if let Err(error) = self.restore(&step) {
            self.history.undo.push_back(step);

            return Err(error);
        }

        self.history.redo.push(current);

        Ok(Some(label))
    }

    /// Make the last edit taken back again and return its label.
    pub fn redo(&mut self) -> Result<Option<String>> {
        let Some(step) = self.history.redo.pop() else { return Ok(None) };
        let label = step.label.clone();
        let current = self.step(label.clone());

        if let Err(error) = self.restore(&step) {
            self.history.redo.push(step);

            return Err(error);
        }

        self.history.undo.push_back(current);

        Ok(Some(label))
    }

    fn restore(&mut self, step: &Step) -> Result<()> {
        let mut project = self.draft.reparse(step.source.clone())?;

        for updates in &self.history.serials[step.serials..] {
            project = with_serials(&project, updates)?;
        }

        self.replace_draft(project, Follow::default())
    }
}
