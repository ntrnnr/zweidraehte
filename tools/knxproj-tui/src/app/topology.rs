//! The topology editor's commands on the application: opening its forms
//! for the selected navigator row, asking before a deletion, and handing
//! the edit to the binary, which may have to open another device before
//! it applies it.

use std::path::Path;

use zweidraehte_editor::catalog::{CatalogPlacement, CatalogProduct, NewDevice};
use zweidraehte_editor::topology::{TopologyAction, TopologyDefaults, free_area, free_line, free_segment};
use zweidraehte_ets_files::archive::{PackageCatalogSelector, PackageStore};
use zweidraehte_project::{AuthoredProject, Labels, ProjectDeviceId, SegmentRef};

use super::App;
use crate::catalog_view::CatalogAddRequest;
use crate::project_view::ProjectNavigationTarget;
use crate::topology_form::{FormEdit, TopologyForm};

/// A deletion waiting for the operator's `y`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologyDeletion {
    pub action: TopologyAction,
    pub question: String,
}

impl App {
    /// The authored project being edited, with its unsaved edits.
    pub fn authored_project(&self) -> Option<&AuthoredProject> {
        self.workspace.project()
    }

    fn selected_project_target(&self) -> Option<ProjectNavigationTarget> {
        self.workspace.selected_target().cloned()
    }

    pub fn topology_form(&self) -> Option<&TopologyForm> {
        self.topology_form.as_ref()
    }

    pub fn topology_form_mut(&mut self) -> Option<&mut TopologyForm> {
        self.topology_form.as_mut()
    }

    pub fn topology_deletion(&self) -> Option<&TopologyDeletion> {
        self.topology_deletion.as_ref()
    }

    pub fn close_topology_form(&mut self) {
        self.topology_form = None;
    }

    /// `N`: a new area, numbered after the ones there are.
    pub fn open_new_area_form(&mut self) {
        let Some(project) = self.authored_project() else { return };

        self.topology_form = Some(TopologyForm::new_area(free_area(project)));
    }

    /// `n`: a new line in the selected area, or a new segment on the
    /// selected line.
    pub fn open_new_child_form(&mut self) {
        let Some(project) = self.authored_project() else { return };

        let defaults = || TopologyDefaults::for_project(project);

        let form = match self.selected_project_target() {
            Some(ProjectNavigationTarget::Area(area)) => {
                Some(TopologyForm::new_line(area, free_line(project, area), defaults()))
            }
            Some(ProjectNavigationTarget::Line(area, line)) => {
                Some(TopologyForm::new_segment(area, line, free_segment(project, area, line), defaults()))
            }
            _ => None,
        };

        match form {
            Some(form) => self.topology_form = Some(form),
            None => self.set_status_message("Select an area to add a line to, or a line to add a segment to"),
        }
    }

    /// Enter on an area, line or segment row: its edit form.
    pub(super) fn open_container_form(&mut self, target: &ProjectNavigationTarget) {
        let Some(project) = self.authored_project() else { return };

        let tree = project.topology_tree();
        let lines = || tree.iter().flat_map(|area| &area.lines);
        let defaults = TopologyDefaults::for_project(project);
        self.topology_form = match target {
            ProjectNavigationTarget::Area(number) => {
                tree.iter().find(|area| area.number == *number).map(TopologyForm::edit_area)
            }
            ProjectNavigationTarget::Line(area, line) => lines()
                .find(|candidate| (candidate.area, candidate.number) == (*area, *line))
                .map(TopologyForm::edit_line)
                .map(|form| form.with_defaults(defaults.clone())),
            ProjectNavigationTarget::Segment(at) => lines()
                .flat_map(|line| &line.segments)
                .find(|segment| segment.at == *at)
                .map(TopologyForm::edit_segment)
                .map(|form| form.with_defaults(defaults.clone())),
            _ => None,
        };
    }

    /// `m`: move the selected device.
    pub fn open_move_form(&mut self) {
        let Some(ProjectNavigationTarget::Device(id)) = self.selected_project_target() else {
            self.set_status_message("Select a device to move");

            return;
        };
        let Some(device) = self.authored_project().and_then(|project| project.devices.get(&id)) else { return };

        // One without an address is moved to get one.
        let proposed = || self.authored_project()?.free_address(device.place?);
        let address = device.address.or_else(proposed);
        let segment = device.place.map_or(0, |at| at.segment);

        self.topology_form = Some(TopologyForm::move_device(id, address, segment));
    }

    /// `T`: the selected device's coupler routing and KNX/IP values.
    pub fn open_device_settings_form(&mut self) {
        let Some(ProjectNavigationTarget::Device(id)) = self.selected_project_target() else {
            self.set_status_message("Select a device to set its routing or KNX/IP values");

            return;
        };
        let Some(project) = self.authored_project() else { return };
        let Some(device) = project.devices.get(&id) else { return };

        // A device has a KNX/IP side where it is on a KNX/IP line, or is
        // the coupler of a line below one (a KNXnet/IP router).
        let ip_line = project.ip_line_of(device).map(|line| line.ip);
        let is_coupler = device.address.is_some_and(|address| address.device() == 0);
        if !is_coupler && ip_line.is_none() {
            self.set_status_message(format!("{id} is no coupler and has no KNX/IP side: nothing to set"));

            return;
        }

        self.topology_form =
            Some(TopologyForm::device_settings(id, is_coupler, device.routing, device.ip.as_ref(), ip_line));
    }

    /// Enter in a form: its edit, handed on, or its error shown in it.
    pub fn confirm_topology_form(&mut self) {
        let Some(form) = &mut self.topology_form else { return };

        match form.confirm() {
            Ok(FormEdit::NewSegment { area, line, draft }) => {
                // The segment comes with its coupler: pick it in the
                // catalogue; the add form takes its address on the line.
                self.topology_form = None;
                self.open_package_catalog_on(area, line);

                if self.catalog_dialog.is_some() {
                    self.catalog_placement = Some(CatalogPlacement::NewSegment { area, line, draft });
                    self.set_status_message("Choose the segment's coupler from the catalogue");
                }
            }
            Ok(FormEdit::Topology(action)) => {
                self.topology_form = None;
                self.pending_topology_action = Some(action);
            }
            Ok(FormEdit::Place { device, on }) => {
                let (place, address) = on.unzip();
                let placing = self.workspace.editor().map(|editor| editor.placing(&device, place, address));
                match placing {
                    Some(Ok(action)) => {
                        self.topology_form = None;
                        self.pending_topology_action = Some(action);
                    }
                    Some(Err(error)) => {
                        if let Some(form) = &mut self.topology_form {
                            form.error = Some(error.to_string());
                        }
                    }
                    None => {}
                }
            }
            Err(error) => form.error = Some(error),
        }
    }

    /// `x` or Delete: ask before deleting the selected row's entity.
    pub fn request_topology_deletion(&mut self) {
        let Some(project) = self.authored_project() else { return };

        let action = match self.selected_project_target() {
            Some(ProjectNavigationTarget::Area(area)) => TopologyAction::RemoveArea(area),
            Some(ProjectNavigationTarget::Line(area, line)) => TopologyAction::RemoveLine { area, line },
            Some(ProjectNavigationTarget::Segment(at)) => {
                let Some(coupler) = project.segment(at).and_then(|segment| segment.router) else { return };

                TopologyAction::RemoveSegment { at, coupler }
            }
            Some(ProjectNavigationTarget::Device(id)) => TopologyAction::RemoveDevice(id),
            Some(ProjectNavigationTarget::Net(_)) | None => {
                self.set_status_message("Select an area, line, segment or device to delete");

                return;
            }
        };

        let Some(question) = action.deletion_question(project) else { return };

        self.topology_deletion = Some(TopologyDeletion { action, question });
    }

    /// The operator's answer to a deletion question.
    pub fn answer_topology_deletion(&mut self, delete: bool) {
        if let Some(deletion) = self.topology_deletion.take()
            && delete
        {
            self.pending_topology_action = Some(deletion.action);
        }
    }

    pub fn take_pending_topology_action(&mut self) -> Option<TopologyAction> {
        self.pending_topology_action.take()
    }

    /// The path of the open project; a standalone product has none.
    pub fn project_path(&self) -> Option<&Path> {
        self.workspace.project_path()
    }

    /// The device shown.
    pub fn current_project_device(&self) -> Option<&ProjectDeviceId> {
        self.workspace.device()
    }

    /// Another device than `device` to open in its place, in navigator
    /// order.
    pub fn other_project_device(&self, device: &ProjectDeviceId) -> Option<ProjectDeviceId> {
        self.workspace.navigation()?.topology.iter().filter_map(|row| row.device()).find(|id| *id != device).cloned()
    }

    /// Refuse an edit that puts a device on a medium its hardware does not
    /// have. This reads the project's packages.
    pub fn check_topology_media(&self, action: &TopologyAction) -> Result<(), String> {
        self.workspace.editor().map_or(Ok(()), |editor| editor.check_media(action).map_err(|error| error.to_string()))
    }

    /// Apply `action` to the project and select what it is about. The
    /// device shown must not be the one the action deletes.
    pub fn apply_topology_action(&mut self, action: TopologyAction) -> Result<String, String> {
        let open = self.workspace.open_project_mut().ok_or("no project is open")?;
        if action.removed_device() == Some(open.device()) {
            return Err("the open device cannot be deleted; open another one first".into());
        }

        open.session.editor_mut().apply_topology(&action).map_err(|error| error.to_string())?;
        open.refresh_navigation();

        if let Some(target) = target_of(&action) {
            open.navigation.select(&target);
        }

        self.refresh_status();

        Ok(format!("{}; press e to save", action.done()))
    }

    /// Add a device from the catalogue and show it. A failed add keeps the
    /// form, and where the device was to go, for the next try.
    pub fn add_catalog_device(&mut self, request: CatalogAddRequest<PackageCatalogSelector>) -> Result<(), String> {
        let id = request.device_id;
        let line = SegmentRef::main(request.address.area(), request.address.line());
        let open = self.workspace.open_project_mut().ok_or("no project is open")?;
        let editor = open.session.editor_mut();
        let packages = editor.project().package_store_directory().ok_or("the project has no package store")?;
        let product =
            CatalogProduct::read(&PackageStore::new(packages), &request.selector).map_err(|error| error.to_string())?;
        editor
            .add_device(NewDevice {
                product,
                id: id.clone(),
                labels: Labels::default(),
                location: None,
                address: Some(request.address),
                placement: self.catalog_placement.clone().or(Some(CatalogPlacement::Segment(line))),
            })
            .map_err(|error| error.to_string())?;
        open.refresh_navigation();
        self.finish_catalog_add();

        // From here on the device is in the project, whether or not it can
        // be shown.
        let message = match self.switch_project_device(&id) {
            Ok(()) => format!("Added project device {id}; press e to save"),
            Err(error) => format!("Added project device {id}, but cannot open it: {error}"),
        };
        self.set_status_message(message);

        Ok(())
    }

    /// Open the catalogue to add a device on line `area`.`line`.
    pub(super) fn open_package_catalog_on(&mut self, area: u8, line: u8) {
        self.open_package_catalog();

        if let Some(dialog) = &mut self.catalog_dialog {
            dialog.set_target_line(area, line);
        }
    }
}

/// The navigator row an edit is about, where it left one.
fn target_of(action: &TopologyAction) -> Option<ProjectNavigationTarget> {
    Some(match action {
        TopologyAction::AddArea { number, .. } | TopologyAction::UpdateArea { new_number: number, .. } => {
            ProjectNavigationTarget::Area(*number)
        }
        TopologyAction::AddLine { area, draft } | TopologyAction::UpdateLine { area, draft, .. } => {
            ProjectNavigationTarget::Line(*area, draft.number)
        }
        TopologyAction::UpdateSegment { at, draft } => {
            ProjectNavigationTarget::Segment(SegmentRef { segment: draft.number, ..*at })
        }
        TopologyAction::RemoveSegment { at, .. } => ProjectNavigationTarget::Line(at.area, at.line),
        TopologyAction::MoveDevice { device, .. } | TopologyAction::DeviceSettings { device, .. } => {
            ProjectNavigationTarget::Device(device.clone())
        }
        _ => return None,
    })
}
