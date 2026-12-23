//! What the terminal shows: one device of an open project, or a product
//! file on its own.

use std::path::Path;

use zweidraehte_editor::{PreparedProduct, ProductEditor, ProductView, ProjectEditor, Result, Session};
use zweidraehte_project::{AuthoredProject, ProjectDeviceId};

use crate::project_view::{ProjectNavigation, ProjectNavigationTarget};

/// A project of which the terminal shows one device at a time, so only
/// that one is open.
pub(super) struct OpenProject {
    pub(super) session: Session,
    pub(super) navigation: ProjectNavigation,
}

pub(super) enum Workspace {
    /// A product file. It can be looked at and tried out, but there is no
    /// project device to save its settings to.
    Product(Box<ProductEditor>),
    Project(Box<OpenProject>),
}

impl OpenProject {
    pub(super) fn new(mut session: Session, device: ProjectDeviceId) -> Self {
        session.show_procedure_of(Some(device.clone()));
        let navigation = ProjectNavigation::from_project(session.editor().project(), device);

        Self { session, navigation }
    }

    /// The device shown.
    pub(super) fn device(&self) -> &ProjectDeviceId {
        &self.navigation.active_device
    }

    /// Show `device` instead of the one shown now.
    pub(super) fn show(&mut self, device: &ProjectDeviceId, product: PreparedProduct) -> Result<()> {
        let editor = self.session.editor_mut();
        editor.open_device(device, product)?;

        if self.navigation.active_device != *device {
            editor.close_device(&self.navigation.active_device);
        }

        self.navigation = ProjectNavigation::from_project(editor.project(), device.clone());
        self.session.show_procedure_of(Some(device.clone()));

        Ok(())
    }

    /// Build the navigator again after an edit, on the row selected now
    /// where it is still there.
    pub(super) fn refresh_navigation(&mut self) {
        let selected = self.navigation.selected_target().cloned();
        self.navigation = ProjectNavigation::from_project(self.session.editor().project(), self.device().clone());

        if let Some(selected) = selected {
            self.navigation.select(&selected);
        }
    }
}

impl Workspace {
    pub(super) fn product(&self) -> &ProductEditor {
        match self {
            Self::Product(product) => product,
            Self::Project(open) => {
                open.session.editor().device(open.device()).expect("the device shown is the open one")
            }
        }
    }

    pub(super) fn view(&self) -> &ProductView {
        self.product().view()
    }

    pub(super) fn open_project(&self) -> Option<&OpenProject> {
        match self {
            Self::Product(_) => None,
            Self::Project(open) => Some(open),
        }
    }

    pub(super) fn open_project_mut(&mut self) -> Option<&mut OpenProject> {
        match self {
            Self::Product(_) => None,
            Self::Project(open) => Some(open),
        }
    }

    pub(super) fn session(&self) -> Option<&Session> {
        self.open_project().map(|open| &open.session)
    }

    pub(super) fn session_mut(&mut self) -> Option<&mut Session> {
        self.open_project_mut().map(|open| &mut open.session)
    }

    pub(super) fn editor(&self) -> Option<&ProjectEditor> {
        self.open_project().map(|open| open.session.editor())
    }

    pub(super) fn editor_mut(&mut self) -> Option<&mut ProjectEditor> {
        self.open_project_mut().map(|open| open.session.editor_mut())
    }

    /// The project with its unsaved edits.
    pub(super) fn project(&self) -> Option<&AuthoredProject> {
        self.editor().map(ProjectEditor::project)
    }

    pub(super) fn project_path(&self) -> Option<&Path> {
        self.editor().map(ProjectEditor::path)
    }

    pub(super) fn device(&self) -> Option<&ProjectDeviceId> {
        self.open_project().map(OpenProject::device)
    }

    pub(super) fn navigation(&self) -> Option<&ProjectNavigation> {
        self.open_project().map(|open| &open.navigation)
    }

    pub(super) fn navigation_mut(&mut self) -> Option<&mut ProjectNavigation> {
        self.open_project_mut().map(|open| &mut open.navigation)
    }

    pub(super) fn selected_target(&self) -> Option<&ProjectNavigationTarget> {
        self.navigation().and_then(ProjectNavigation::selected_target)
    }

    /// Edit the product shown, and the project with it where it is one of
    /// its devices.
    pub(super) fn edit<T>(&mut self, edit: impl FnOnce(&mut ProductEditor) -> T) -> Result<T> {
        match self {
            Self::Product(product) => Ok(edit(product)),
            Self::Project(open) => {
                let device = open.device().clone();
                let result = open.session.editor_mut().edit_device(&device, format!("Changed {device}"), edit)?;
                open.refresh_navigation();

                Ok(result)
            }
        }
    }

    pub(super) fn ensure_com_objects(&mut self) -> bool {
        match self {
            Self::Product(product) => product.ensure_com_objects(),
            Self::Project(open) => open.session.editor_mut().ensure_com_objects(&open.navigation.active_device),
        }
    }

    pub(super) fn ensure_memory(&mut self) -> bool {
        match self {
            Self::Product(product) => product.ensure_memory(None),
            Self::Project(open) => open.session.editor_mut().ensure_memory(&open.navigation.active_device),
        }
    }
}
