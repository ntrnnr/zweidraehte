//! A new project without devices.

use std::path::Path;

use zweidraehte_project::{
    AreaDraft, AuthoredProject, Labels, LineDraft, LineTreeDraft, Medium, ProjectDraft, ProjectInformation,
    ProjectStore, render_project,
};

use crate::ets_rest::EtsRemains;
use crate::topology::TopologyDefaults;
use crate::{Error, Result};

/// What is decided about a project before it is there. All of it can be changed
/// in the project later.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NewProject {
    pub name: Option<String>,
    /// Line 1.1, for the first devices to go onto.
    pub first_line: Option<FirstLine>,
}

/// Line 1.1 of a new project and the area it is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstLine {
    pub area_name: String,
    pub line_name: String,
    pub medium: Medium,
}

/// Make the project `target` as `new` says, with an empty store for its keys.
///
/// Folders that are missing are made. `target` must not exist, and neither may
/// the keys of a project beside it.
pub fn create_project(target: &Path, new: &NewProject) -> Result<()> {
    refuse_existing(target)?;

    // The domain address of a line on an open medium has to be one of its own,
    // which is drawn by chance.
    let defaults = TopologyDefaults::for_project(&AuthoredProject::parse(String::new())?);
    let areas = new.first_line.iter().map(|first| AreaDraft {
        number: 1,
        name: first.area_name.clone(),
        labels: Labels::default(),
        lines: vec![LineTreeDraft {
            line: LineDraft {
                number: 1,
                name: first.line_name.clone(),
                medium: first.medium,
                domain: defaults.domains.iter().find(|(of, _)| *of == first.medium).map(|(_, domain)| *domain),
                ip: defaults.ip.filter(|_| first.medium == Medium::Ip),
            },
            labels: Labels::default(),
            devices: Vec::new(),
            segments: Vec::new(),
        }],
    });
    let draft = ProjectDraft {
        information: ProjectInformation {
            labels: Labels { name: new.name.clone(), ..Labels::default() },
            ..ProjectInformation::default()
        },
        areas: areas.collect(),
        ..ProjectDraft::default()
    };

    ProjectStore::write_authored(target, None, &render_project(&draft)?)?;
    ProjectStore::open(target)?.initialize()?;

    Ok(())
}

/// A project shares its folder with its keys and its state, so a second one
/// beside them would take them for its own.
pub(crate) fn refuse_existing(target: &Path) -> Result<()> {
    let mut files = ProjectStore::input_files(target).chain([EtsRemains::directory(target)]);

    match files.find(|path| path.exists()) {
        Some(path) => Err(Error::ProjectExists(path)),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use zweidraehte_project::{DomainAddress, SegmentRef};

    use super::*;

    fn with_line(medium: Medium) -> NewProject {
        let first_line = FirstLine { area_name: "Ground floor".into(), line_name: "Living rooms".into(), medium };

        NewProject { name: Some("Müller \"house\"".into()), first_line: Some(first_line) }
    }

    #[test]
    fn a_new_project_says_what_was_chosen_and_can_be_used_at_once() {
        for medium in [Medium::Tp1, Medium::Pl110, Medium::Rf, Medium::Ip] {
            let directory = tempfile::tempdir().expect("a temporary directory can be made");
            let target = directory.path().join("houses/mueller/mueller.knx");
            create_project(&target, &with_line(medium)).expect("nothing is in the way");

            let store = ProjectStore::open(&target).expect("the project can be read");
            assert!(store.secure_state_ready());

            let project = store.authored();
            project.validate_download().expect("nothing is wrong with it");
            assert_eq!(project.information.labels.name.as_deref(), Some("Müller \"house\""));

            let line = project.segment(SegmentRef::main(1, 1)).expect("the line is there");
            assert_eq!(line.medium, medium);
            let has_domain = match medium {
                Medium::Tp1 => line.domain.is_none(),
                Medium::Pl110 => matches!(line.domain, Some(DomainAddress::Pl(_))),
                Medium::Rf => matches!(line.domain, Some(DomainAddress::Rf(_))),
                Medium::Ip => matches!(line.domain, Some(DomainAddress::Ip(_))),
            };
            assert!(has_domain, "{medium:?}: {:?}", line.domain);
        }
    }

    #[test]
    fn a_new_project_can_be_empty() {
        let directory = tempfile::tempdir().expect("a temporary directory can be made");
        let target = directory.path().join("house.knx");
        create_project(&target, &NewProject::default()).expect("nothing is in the way");

        let store = ProjectStore::open(&target).expect("the project can be read");
        assert!(store.authored().topology_tree().is_empty());
    }

    #[test]
    fn a_folder_with_a_project_takes_no_second_one() {
        let directory = tempfile::tempdir().expect("a temporary directory can be made");
        let target = directory.path().join("house.knx");
        create_project(&target, &with_line(Medium::Tp1)).expect("nothing is in the way");
        let before = std::fs::read_to_string(&target).expect("the project can be read");

        for name in ["house.knx", "office.knx"] {
            let result = create_project(&target.with_file_name(name), &NewProject::default());
            assert!(matches!(result, Err(Error::ProjectExists(_))), "{name}: {result:?}");
        }
        assert_eq!(std::fs::read_to_string(&target).expect("the project is still there"), before);
        assert!(!target.with_file_name("office.knx").exists());
    }
}
