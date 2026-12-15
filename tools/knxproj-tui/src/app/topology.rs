//! The topology editor's commands on the application: opening its forms
//! for the selected navigator row, asking before a deletion, and handing
//! the edit to the binary, which may have to open another device before
//! it applies it.

use zweidraehte_project::{
    AuthoredProject, DomainAddress, IpLineConfiguration, Medium, ProjectDeviceId, ProjectInstallationId, SegmentDraft,
    SegmentRef,
};

use super::App;
use crate::project_view::ProjectNavigationTarget;
use crate::topology_form::{TopologyAction, TopologyDefaults, TopologyForm};

/// A deletion waiting for the operator's `y`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologyDeletion {
    pub action: TopologyAction,
    pub question: String,
}

/// Where the catalogue's next device goes beyond its line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogPlacement {
    /// The device is the coupler of this new segment.
    NewSegment { area: u8, line: u8, draft: SegmentDraft },
    /// The device goes onto this existing sub-segment.
    Segment(SegmentRef),
}

/// The first number from `start` that `taken` does not hold.
fn free_number(start: u8, end: u8, taken: impl Fn(u8) -> bool) -> u8 {
    (start..=end).find(|number| !taken(*number)).unwrap_or(start)
}

impl App {
    /// The authored project being edited, with its unsaved edits.
    pub fn authored_project(&self) -> Option<&AuthoredProject> {
        self.project.context().and_then(|context| context.authored.as_ref())
    }

    fn selected_project_target(&self) -> Option<ProjectNavigationTarget> {
        self.project.navigation().and_then(|navigation| navigation.selected_target()).cloned()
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

        let tree = project.topology_tree();
        let number = free_number(1, 15, |number| tree.iter().any(|area| area.number == number));
        self.topology_form = Some(TopologyForm::new_area(number));
    }

    /// `n`: a new line in the selected area, or a new segment on the
    /// selected line.
    pub fn open_new_child_form(&mut self) {
        let Some(project) = self.authored_project() else { return };

        let tree = project.topology_tree();

        let form = match self.selected_project_target() {
            Some(ProjectNavigationTarget::Area(area)) => {
                let lines = tree.iter().find(|candidate| candidate.number == area).map(|area| &area.lines);
                let taken = |number| lines.is_some_and(|lines| lines.iter().any(|line| line.number == number));

                Some(TopologyForm::new_line(area, free_number(1, 15, taken), self.topology_defaults()))
            }
            Some(ProjectNavigationTarget::Line(area, line)) => {
                let segments = tree
                    .iter()
                    .filter(|candidate| candidate.number == area)
                    .flat_map(|area| &area.lines)
                    .find(|candidate| candidate.number == line)
                    .map(|line| &line.segments);
                let taken = |number| {
                    segments.is_some_and(|segments| segments.iter().any(|segment| segment.at.segment == number))
                };

                Some(TopologyForm::new_segment(area, line, free_number(1, 255, taken), self.topology_defaults()))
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
        let defaults = self.topology_defaults();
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

    /// What a new line or segment is proposed: a fresh domain address for
    /// each medium, unused in the project, and the KNX/IP line values of
    /// the project's other KNX/IP lines, else the specification's default
    /// project and installation 0.0.
    fn topology_defaults(&self) -> TopologyDefaults {
        let Some(project) = self.authored_project() else { return TopologyDefaults::default() };

        let tree = project.topology_tree();
        let lines = || tree.iter().flat_map(|area| &area.lines);
        let taken: Vec<DomainAddress> = lines()
            .flat_map(|line| std::iter::once(line.domain).chain(line.segments.iter().map(|segment| segment.domain)))
            .flatten()
            .collect();
        let domains = [Medium::Pl110, Medium::Rf, Medium::Ip]
            .into_iter()
            .filter_map(|medium| DomainAddress::propose(medium, &taken).ok().flatten().map(|domain| (medium, domain)))
            .collect();
        let ip = lines().find_map(|line| line.ip).or_else(|| {
            Some(IpLineConfiguration {
                project_installation_id: ProjectInstallationId::new(0, 0).expect("0.0 is in range"),
                multicast_latency_tolerance_ms: None,
                sync_latency_fraction: None,
                routing: None,
            })
        });

        TopologyDefaults { domains, ip }
    }

    /// `m`: move the selected device.
    pub fn open_move_form(&mut self) {
        let Some(ProjectNavigationTarget::Device(id)) = self.selected_project_target() else {
            self.set_status_message("Select a device to move");

            return;
        };
        let Some(device) = self.authored_project().and_then(|project| project.devices.get(&id)) else { return };

        self.topology_form = Some(TopologyForm::move_device(id, device.address, device.segment));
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
        if device.address.device() != 0 && ip_line.is_none() {
            self.set_status_message(format!("{id} is no coupler and has no KNX/IP side: nothing to set"));

            return;
        }

        self.topology_form =
            Some(TopologyForm::device_settings(id, device.address, device.routing, device.ip.as_ref(), ip_line));
    }

    /// Enter in a form: its edit, handed on, or its error shown in it.
    pub fn confirm_topology_form(&mut self) {
        let Some(form) = &mut self.topology_form else { return };

        match form.confirm() {
            Ok(TopologyAction::AddSegment { area, line, draft }) => {
                // The segment comes with its coupler: pick it in the
                // catalogue; the add form takes its address on the line.
                self.topology_form = None;
                self.open_package_catalog_on(area, line);

                if self.catalog_dialog.is_some() {
                    self.catalog_placement = Some(CatalogPlacement::NewSegment { area, line, draft });
                    self.set_status_message("Choose the segment's coupler from the catalogue");
                }
            }
            Ok(action) => {
                self.topology_form = None;
                self.pending_topology_action = Some(action);
            }
            Err(error) => form.error = Some(error),
        }
    }

    /// `x` or Delete: ask before deleting the selected row's entity.
    pub fn request_topology_deletion(&mut self) {
        let Some(project) = self.authored_project() else { return };

        let deletion = match self.selected_project_target() {
            Some(ProjectNavigationTarget::Area(area)) => TopologyDeletion {
                action: TopologyAction::RemoveArea(area),
                question: format!("Delete area {area} and its empty lines?"),
            },
            Some(ProjectNavigationTarget::Line(area, line)) => TopologyDeletion {
                action: TopologyAction::RemoveLine { area, line },
                question: format!("Delete line {area}.{line}?"),
            },
            Some(ProjectNavigationTarget::Segment(at)) => {
                let Some(segment) = project.segment(at) else { return };

                let coupler = segment.router.unwrap_or_else(|| unreachable!("a sub-segment has its coupler"));

                TopologyDeletion {
                    question: format!(
                        "Delete segment {}.{}/{} with its coupler {coupler}? The coupler's keys and programming record go when you save.",
                        at.area, at.line, at.segment
                    ),
                    action: TopologyAction::RemoveSegment { at, coupler },
                }
            }
            Some(ProjectNavigationTarget::Device(id)) => {
                let address = project.devices.get(&id).map(|device| device.address);
                TopologyDeletion {
                    question: format!(
                        "Delete {id}{}? Its keys and programming record go when you save; a Data Secure device is then reached only by its FDSK after a factory reset.",
                        address.map_or_else(String::new, |address| format!(" at {address}"))
                    ),
                    action: TopologyAction::RemoveDevice(id),
                }
            }
            Some(ProjectNavigationTarget::Net(_)) | None => {
                self.set_status_message("Select an area, line, segment or device to delete");

                return;
            }
        };

        self.topology_deletion = Some(deletion);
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

    /// The device open in the editor.
    /// The path of the open project; a standalone product has none.
    pub fn project_path(&self) -> Option<&std::path::Path> {
        self.project.context().filter(|context| context.authored.is_some()).map(|context| context.path.as_path())
    }

    pub fn current_project_device(&self) -> Option<&ProjectDeviceId> {
        self.project.context().map(|context| &context.device)
    }

    /// Another device than `device` to open in its place, in navigator
    /// order.
    pub fn other_project_device(&self, device: &ProjectDeviceId) -> Option<ProjectDeviceId> {
        self.project.navigation()?.topology.iter().filter_map(|row| row.device()).find(|id| *id != device).cloned()
    }

    /// Apply `action` to the draft source: the open device is staged first
    /// so its unsaved edits are in the source the edit works on; the result
    /// is reparsed and validated, and nothing is kept unless it passes.
    /// The open device must not be the one the action deletes.
    pub fn apply_topology_action(&mut self, action: TopologyAction) -> Result<String, String> {
        let message = self.project.apply_topology(self.product.view(), &action)?;

        if let Err(error) = self.refresh_programming_statuses_after_edit() {
            self.set_status_message(format!("Cannot recalculate programming status: {error}"));
        }

        Ok(message)
    }

    /// Open the catalogue to add a device on line `area`.`line`.
    pub(super) fn open_package_catalog_on(&mut self, area: u8, line: u8) {
        self.open_package_catalog();

        if let Some(dialog) = &mut self.catalog_dialog {
            dialog.set_target_line(area, line);
        }
    }

    /// Where the catalogue's device goes beyond its line, once.
    pub fn take_catalog_placement(&mut self) -> Option<CatalogPlacement> {
        self.catalog_placement.take()
    }

    /// Put a placement back after an add that failed, for the next try.
    pub fn restore_catalog_placement(&mut self, placement: CatalogPlacement) {
        self.catalog_placement = Some(placement);
    }
}
