//! Areas, lines and segments, and the devices on them.

use zweidraehte_ets_files::archive::PackageStore;
use zweidraehte_project::{
    AuthoredProject, CouplerRoutingPolicy, DomainAddress, IpDeviceConfiguration, IpLineConfiguration, LineDraft,
    Medium, ProjectDevice, ProjectDeviceId, ProjectInstallationId, SegmentDraft, SegmentRef, TopologyLine,
};
use zweidraehte_proto::address::IndividualAddress;

use crate::catalog::{check_medium, is_coupler};
use crate::document::package_selector;
use crate::project::{ProjectEditor, draft_device};
use crate::{Error, Result};

/// One edit of the topology.
///
/// A new segment is not among them: it comes with its coupler, by
/// [`ProjectEditor::add_device`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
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
    /// Give an area another number, and the addresses in it along with it.
    RenumberArea {
        number: u8,
        new_number: u8,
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
    /// Give a line another number, and the addresses on it along with it.
    RenumberLine {
        area: u8,
        line: u8,
        new_number: u8,
    },
    RemoveLine {
        area: u8,
        line: u8,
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
    /// Put a device on a segment with an address of its line, or take it off
    /// its line. The address can wait. [`ProjectEditor::placing`] makes one.
    MoveDevice {
        device: ProjectDeviceId,
        place: Option<SegmentRef>,
        address: Option<IndividualAddress>,
        /// What it passes on there, which the coupler of a line has to say.
        routing: Option<CouplerRoutingPolicy>,
    },
    RemoveDevice(ProjectDeviceId),
    /// A device's coupler routing and KNX/IP values.
    DeviceSettings {
        device: ProjectDeviceId,
        routing: Option<CouplerRoutingPolicy>,
        ip: Option<IpDeviceConfiguration>,
    },
}

impl TopologyAction {
    /// What the edit did, for the operator.
    pub fn done(&self) -> String {
        match self {
            Self::AddArea { number, .. } => format!("Added area {number}"),
            Self::UpdateArea { number, .. } => format!("Changed area {number}"),
            Self::RenumberArea { number, new_number } => format!("Renumbered area {number} to {new_number}"),
            Self::RemoveArea(number) => format!("Deleted area {number}"),
            Self::AddLine { area, draft } => format!("Added line {area}.{}", draft.number),
            Self::UpdateLine { area, line, .. } => format!("Changed line {area}.{line}"),
            Self::RenumberLine { area, line, new_number } => {
                format!("Renumbered line {area}.{line} to {area}.{new_number}")
            }
            Self::RemoveLine { area, line } => format!("Deleted line {area}.{line}"),
            Self::UpdateSegment { at, .. } => format!("Changed segment {}.{}/{}", at.area, at.line, at.segment),
            Self::RemoveSegment { at, coupler } => {
                format!("Deleted segment {}.{}/{} and its coupler {coupler}", at.area, at.line, at.segment)
            }
            Self::MoveDevice { device, address: Some(address), .. } => format!("Moved {device} to {address}"),
            Self::MoveDevice { device, place: Some(place), .. } => {
                format!("Put {device} on segment {place} without an address")
            }
            Self::MoveDevice { device, .. } => format!("Took {device} off its line"),
            Self::RemoveDevice(device) => format!("Deleted {device}"),
            Self::DeviceSettings { device, .. } => format!("Changed the settings of {device}"),
        }
    }

    /// What to ask the operator before a deletion; `None` for an edit that
    /// deletes nothing.
    pub fn deletion_question(&self, project: &AuthoredProject) -> Option<String> {
        Some(match self {
            Self::RemoveArea(area) => format!("Delete area {area} and its empty lines?"),
            Self::RemoveLine { area, line } => format!("Delete line {area}.{line}?"),
            Self::RemoveSegment { at, coupler } => format!(
                "Delete segment {}.{}/{} with its coupler {coupler}? The coupler's keys and programming record go when you save.",
                at.area, at.line, at.segment
            ),
            Self::RemoveDevice(id) => {
                let address = project.devices.get(id).and_then(|device| device.address);
                let address = address.map(|address| format!(" at {address}"));

                format!(
                    "Delete {id}{}? Its keys and programming record go when you save; a Data Secure device is then reached only by its FDSK after a factory reset.",
                    address.unwrap_or_default()
                )
            }
            _ => return None,
        })
    }

    /// The device the edit deletes.
    pub fn removed_device(&self) -> Option<&ProjectDeviceId> {
        match self {
            Self::RemoveDevice(device) | Self::RemoveSegment { coupler: device, .. } => Some(device),
            _ => None,
        }
    }

    fn render(&self, project: &AuthoredProject) -> Result<String> {
        Ok(match self {
            Self::AddArea { number, name } => project.render_area_add(*number, name)?,
            Self::UpdateArea { number, new_number, name } => project.render_area_update(*number, *new_number, name)?,
            Self::RenumberArea { number, new_number } => project.render_area_renumber(*number, *new_number)?,
            Self::RemoveArea(number) => project.render_area_remove(*number)?,
            Self::AddLine { area, draft } => project.render_line_add(*area, draft)?,
            Self::UpdateLine { area, line, draft } => project.render_line_update(*area, *line, draft)?,
            Self::RenumberLine { area, line, new_number } => project.render_line_renumber(*area, *line, *new_number)?,
            Self::RemoveLine { area, line } => project.render_line_remove(*area, *line)?,
            Self::UpdateSegment { at, draft } => project.render_segment_update(at.area, at.line, at.segment, draft)?,
            Self::RemoveSegment { at, .. } => project.render_segment_remove(at.area, at.line, at.segment)?,
            Self::MoveDevice { device, place, address, routing } => {
                move_device(project, device, *place, *address, *routing)?
            }
            Self::RemoveDevice(device) => project.render_device_remove(device)?,
            Self::DeviceSettings { device, routing, ip } => {
                let existing = project.devices.get(device).ok_or_else(|| Error::UnknownDevice(device.clone()))?;
                let mut draft = draft_device(project, existing);
                draft.routing = *routing;
                draft.ip = ip.clone();

                project.render_device_update(&draft)?
            }
        })
    }
}

/// The project with `id` moved, and with the policy `routing`.
fn move_device(
    project: &AuthoredProject,
    id: &ProjectDeviceId,
    place: Option<SegmentRef>,
    address: Option<IndividualAddress>,
    routing: Option<CouplerRoutingPolicy>,
) -> Result<String> {
    let device = project.devices.get(id).ok_or_else(|| Error::UnknownDevice(id.clone()))?;
    let mut project = project.clone();

    // Only the coupler of a line has a policy, and it cannot be without. While
    // the device has no address it is free to have one or not.
    if device.routing != routing {
        project = project.reparse(project.render_device_move(id, device.place, None)?)?;
        let mut draft = draft_device(&project, &project.devices[id]);
        draft.routing = routing;
        project = project.reparse(project.render_device_update(&draft)?)?;
    }

    Ok(project.render_device_move(id, place, address)?)
}

// ================================================================================
// Proposals for a new area, line or segment
// ================================================================================

/// The first number from `start` that `taken` does not hold.
fn free_number(start: u8, end: u8, taken: impl Fn(u8) -> bool) -> u8 {
    (start..=end).find(|number| !taken(*number)).unwrap_or(start)
}

fn lines(project: &AuthoredProject) -> Vec<TopologyLine> {
    project.topology_tree().into_iter().flat_map(|area| area.lines).collect()
}

pub fn free_area(project: &AuthoredProject) -> u8 {
    let areas = project.topology_tree();

    free_number(1, 15, |number| areas.iter().any(|area| area.number == number))
}

pub fn free_line(project: &AuthoredProject, area: u8) -> u8 {
    let lines = lines(project);

    free_number(1, 15, |number| lines.iter().any(|line| (line.area, line.number) == (area, number)))
}

pub fn free_segment(project: &AuthoredProject, area: u8, line: u8) -> u8 {
    let lines = lines(project);

    free_number(1, 255, |number| {
        lines
            .iter()
            .filter(|candidate| (candidate.area, candidate.number) == (area, line))
            .flat_map(|line| &line.segments)
            .any(|segment| segment.at.segment == number)
    })
}

/// What a form proposes where the operator does not care to choose: a
/// domain address for each medium that has one, and the KNX/IP line values.
/// Every proposal can be changed in the form.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TopologyDefaults {
    pub domains: Vec<(Medium, DomainAddress)>,
    /// The project and installation of a new KNX/IP line: another KNX/IP
    /// line's, or the specification's default 0.0.
    pub ip: Option<IpLineConfiguration>,
}

impl TopologyDefaults {
    /// A domain address for each medium that no line of `project` uses, and
    /// the KNX/IP values its lines share.
    pub fn for_project(project: &AuthoredProject) -> Self {
        let lines = lines(project);
        let taken: Vec<DomainAddress> = lines
            .iter()
            .flat_map(|line| std::iter::once(line.domain).chain(line.segments.iter().map(|segment| segment.domain)))
            .flatten()
            .collect();
        let domains = [Medium::Pl110, Medium::Rf, Medium::Ip]
            .into_iter()
            .filter_map(|medium| DomainAddress::propose(medium, &taken).ok().flatten().map(|domain| (medium, domain)))
            .collect();

        let ip = lines.iter().find_map(|line| line.ip).unwrap_or_else(|| IpLineConfiguration {
            project_installation_id: ProjectInstallationId::new(0, 0).expect("0.0 is in range"),
            multicast_latency_tolerance_ms: None,
            sync_latency_fraction: None,
            routing: None,
        });

        Self { domains, ip: Some(ip) }
    }

    /// The domain proposed for `medium`, as it is typed; empty for a medium
    /// without one.
    pub fn domain(&self, medium: Medium) -> String {
        self.domains
            .iter()
            .find(|(candidate, _)| *candidate == medium)
            .map_or_else(String::new, |(_, domain)| domain.to_string())
    }
}

// ================================================================================
// Applying an edit
// ================================================================================

impl ProjectEditor {
    /// Refuse an edit that would put a device on a medium its product's
    /// hardware does not declare: a device moved onto another medium, or a
    /// line or segment whose devices stay while its medium changes.
    ///
    /// The project cannot tell; the product packages can, and are read
    /// here. That is why [`Self::apply_topology`] leaves it to the caller.
    pub fn check_media(&self, action: &TopologyAction) -> Result<()> {
        let project = self.project();

        let on_segment = |at: SegmentRef, medium: Medium| {
            let devices = project.devices.values().filter(move |device| device.place == Some(at));
            devices.map(move |device| (device, medium)).collect()
        };

        let affected: Vec<(&ProjectDevice, Medium)> = match action {
            TopologyAction::MoveDevice { device, place, .. } => project
                .devices
                .get(device)
                .zip(place.and_then(|at| project.segment(at)))
                .map(|(device, target)| (device, target.medium))
                .into_iter()
                .collect(),
            TopologyAction::UpdateLine { area, line, draft } => {
                on_segment(SegmentRef::main(*area, *line), draft.medium)
            }
            // Its coupler is one of them.
            TopologyAction::UpdateSegment { at, draft } => on_segment(*at, draft.medium),
            _ => Vec::new(),
        };

        let Some(directory) = project.package_store_directory() else { return Ok(()) };
        let packages = PackageStore::new(directory);

        for (device, medium) in affected {
            let leaf = packages.resolve_catalog_item(&package_selector(device))?;

            check_medium(&leaf, medium)
                .map_err(|error| Error::Device { device: device.id.clone(), error: Box::new(error) })?;
        }

        Ok(())
    }

    /// What puts the device `id` on the segment `place` with `address`, or takes
    /// it off its line without a place.
    ///
    /// The coupler of a line filters until its settings say otherwise. Whether
    /// the device can be one is up to its product, which is read here.
    pub fn placing(
        &self,
        id: &ProjectDeviceId,
        place: Option<SegmentRef>,
        address: Option<IndividualAddress>,
    ) -> Result<TopologyAction> {
        let project = self.project();
        let device = project.devices.get(id).ok_or_else(|| Error::UnknownDevice(id.clone()))?;

        let couples_line = address.is_some_and(|address| address.device() == 0) && place.is_some_and(|at| at.is_main());
        let routing = match (couples_line, device.routing) {
            (false, _) => None,
            (true, Some(routing)) => Some(routing),
            (true, None) => {
                let directory = project.package_store_directory().ok_or(Error::NoPackageStore)?;
                let leaf = PackageStore::new(directory).resolve_catalog_item(&package_selector(device))?;

                is_coupler(&leaf).then_some(CouplerRoutingPolicy::Filter)
            }
        };

        Ok(TopologyAction::MoveDevice { device: id.clone(), place, address, routing })
    }

    /// Apply `action`. If the result has a problem that stops a download and
    /// that the project did not have before, nothing changes. A deleted device
    /// is closed, and its keys and programming record go with the next save.
    pub fn apply_topology(&mut self, action: &TopologyAction) -> Result<()> {
        let next = self.project().reparse(action.render(self.project())?)?;
        self.check_for_new_problems(&next)?;

        self.commit_topology(action.done(), next)
    }

    /// [`Self::apply_topology`] for several actions, as one step that `label`
    /// names. Each is made for the project that the ones before it leave.
    pub fn apply_topology_in_turn<A>(
        &mut self,
        label: impl Into<String>,
        actions: impl IntoIterator<Item = A>,
    ) -> Result<()>
    where
        A: FnOnce(&AuthoredProject) -> TopologyAction,
    {
        let mut next = self.project().clone();
        for action in actions {
            next = next.reparse(action(&next).render(&next)?)?;
        }
        self.check_for_new_problems(&next)?;

        self.commit_topology(label.into(), next)
    }
}
