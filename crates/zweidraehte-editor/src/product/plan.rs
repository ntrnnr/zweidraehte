//! Everything a download of a device would do, laid out to be looked at.
//!
//! It is made with the programming status, from the inputs a download uses:
//! the keys of the project, the other devices and the last known state.
//! Nothing of it is asked of the device, which may turn a download into less
//! than is here.

use zweidraehte_commissioning::{DeviceBuilds, PlannedDownload};
use zweidraehte_download::build::PlacedTable;
use zweidraehte_download::interp::Rehearsal;
use zweidraehte_download::{Image, ImageRange};
use zweidraehte_ets_files::product::ParameterLocation;
use zweidraehte_project::LoadedPart;

use super::memory::{MemorySegment, ParameterAnnotations, memory_segments};
use super::procedure::ProcedureView;
use crate::error_message;

#[derive(Debug)]
pub struct DownloadPlan {
    /// What each kind of download does. The one of the application comes
    /// first, and is the full download.
    pub parts: Vec<PlannedPart>,
}

/// What a download of one part of the device does.
#[derive(Debug)]
pub struct PlannedPart {
    pub part: LoadedPart,
    /// Has the reason where nothing could be built. The rest is empty then.
    pub procedure: ProcedureView,
    /// The management services that carry the procedure out, for each of its
    /// rows, found without the device. `None` where nothing could be built.
    pub rehearsal: Option<Rehearsal>,
    /// The mask the build is for, as in `MV-07B0`.
    pub mask_id: String,
    pub required_apdu_length: u16,
    /// The octets to write. An annotation names its parameter by the ID;
    /// [`super::ProductEditor::parameter_label`] has the words.
    pub segments: Vec<MemorySegment>,
    /// Whether the segments are compared with the image of the last
    /// download.
    pub is_recorded: bool,
    pub programs: Vec<ProgramRegion>,
    pub tables: Vec<PlacedTable>,
}

/// A segment as the application program declares it. A build joins those
/// that lie next to each other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramRegion {
    pub id: String,
    pub range: ImageRange,
    /// Such as `EEPROM`, where the product says it.
    pub memory_type: Option<String>,
}

impl DownloadPlan {
    pub(crate) fn new(builds: Result<DeviceBuilds, String>, recorded: Option<&Image>) -> Self {
        let parts = match builds {
            Ok(builds) => {
                // The label is looked up when it is shown, in the language
                // the product is shown in then.
                let parameters: Vec<_> =
                    builds.parameters.into_iter().map(|location| (location.clone(), location.id)).collect();
                let plan = |(part, build): (LoadedPart, Result<PlannedDownload, _>)| {
                    let build = build.map_err(|error| error_message(&error));

                    PlannedPart::new(part, build, &parameters, recorded)
                };

                builds.parts.into_iter().map(plan).collect()
            }
            Err(error) => vec![PlannedPart::failed(LoadedPart::Application, error)],
        };

        Self { parts }
    }

    pub fn part(&self, part: LoadedPart) -> Option<&PlannedPart> {
        self.parts.iter().find(|planned| planned.part == part)
    }
}

impl PlannedPart {
    fn failed(part: LoadedPart, error: String) -> Self {
        Self {
            part,
            procedure: ProcedureView { message: Some(error), ..ProcedureView::default() },
            rehearsal: None,
            mask_id: String::new(),
            required_apdu_length: 0,
            segments: Vec::new(),
            is_recorded: false,
            programs: Vec::new(),
            tables: Vec::new(),
        }
    }

    fn new(
        part: LoadedPart,
        planned: Result<PlannedDownload, String>,
        parameters: &[(ParameterLocation, String)],
        recorded: Option<&Image>,
    ) -> Self {
        let PlannedDownload { download: build, rehearsal } = match planned {
            Ok(planned) => planned,
            Err(error) => return Self::failed(part, error),
        };

        let programs: Vec<_> =
            build.device.applications.iter().flat_map(|application| application.segments.iter().cloned()).collect();
        let annotations = ParameterAnnotations::new(parameters, &programs);

        Self {
            part,
            procedure: ProcedureView::new(&build),
            rehearsal: Some(rehearsal),
            segments: memory_segments(&build, &annotations, recorded),
            is_recorded: recorded.is_some(),
            programs: programs
                .into_iter()
                .map(|program| ProgramRegion {
                    range: ImageRange::new(program.location, program.data.len() as u32),
                    id: program.id,
                    memory_type: program.memory_type,
                })
                .collect(),
            required_apdu_length: build.build.required_apdu_length,
            mask_id: build.mask_id,
            tables: build.tables,
        }
    }

    /// Why nothing could be built.
    pub fn problem(&self) -> Option<&str> {
        self.procedure.message.as_deref()
    }
}
