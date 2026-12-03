//! Content guards shared by input acquisition and reviewed imports.

use crate::project::error::{Error, Result};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub(super) struct FileRevision(pub(super) BTreeMap<PathBuf, Option<[u8; 32]>>);

impl FileRevision {
    pub(super) fn capture(paths: impl IntoIterator<Item = PathBuf>) -> Result<Self> {
        Ok(Self(paths.into_iter().map(|path| Ok((path.clone(), file_digest(&path)?))).collect::<Result<_>>()?))
    }

    /// Read a consistent set of file-backed project inputs and return the revision
    /// used.
    ///
    /// Watch each file in `paths` before invoking `read`. If reading discovers
    /// another dependency, such as an installation catalog, register it before
    /// opening it. Recheck all watched files at the end. On a change, return
    /// `changed` and discard the result. The caller can recheck the returned
    /// revision before using the data.
    ///
    /// Each acquisition path chooses its own project, credentials and product scope.
    ///
    /// | | programming | status | management |
    /// |---|---|---|---|
    /// | entry | `ProjectOperationInputs::load` | `ProjectStatusCache::load` | `management_inputs` |
    /// | project | reopened inside the window, must still be the caller's source | opened inside the window | the session writer's own store |
    /// | unsaved draft | no | yes, against the saved source it was made from | no |
    /// | keyring | loaded inside the window, its file watched | the same | the caller's value, no file read |
    /// | products | selected devices and their secure peers | scope or every active device | credentialed or secured devices |
    /// | catalog | supplied, else automatic | supplied, else automatic | supplied only |
    /// | parsed products | read anew | kept between loads | read anew |
    /// | changed input | `OperationInputsChanged` | `StatusInputsChanged` | `OperationInputsChanged` |
    pub(super) fn consistent<T>(
        paths: impl IntoIterator<Item = PathBuf>,
        changed: impl FnOnce() -> Error,
        read: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<(T, Self)> {
        let mut files = Self::capture(paths)?;
        let value = read(&mut files)?;
        files.verify(changed)?;

        Ok((value, files))
    }

    /// Register a dependency discovered during acquisition, before reading its
    /// contents.
    pub(super) fn watch(&mut self, path: &Path) -> Result<Option<[u8; 32]>> {
        let digest = file_digest(path)?;
        self.0.insert(path.to_path_buf(), digest);

        Ok(digest)
    }

    pub(super) fn verify(&self, changed: impl FnOnce() -> Error) -> Result<()> {
        for (path, digest) in &self.0 {
            if file_digest(path)? != *digest {
                return Err(changed());
            }
        }
        Ok(())
    }
}

fn file_digest(path: &Path) -> Result<Option<[u8; 32]>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(Sha256::digest(&bytes).into())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verify that changes to initial or newly discovered dependencies invalidate
    /// the entire read.
    #[test]
    fn a_reading_between_two_looks_hands_out_nothing_once_a_watched_file_changed() {
        let directory = tempfile::tempdir().expect("directory");
        let project = directory.path().join("project.knx");
        let catalog = directory.path().join("knx_master.xml");

        std::fs::write(&project, "saved").expect("project");
        std::fs::write(&catalog, "installed").expect("catalog");

        let changed = || Error::OperationInputsChanged;

        // Nothing changes: the reading is handed out with the revision of
        // everything it watched, the late file included.
        let (read, files) = FileRevision::consistent([project.clone()], changed, |files| {
            files.watch(&catalog)?;
            Ok("read")
        })
        .expect("unchanged input");

        assert_eq!(read, "read");
        assert_eq!(files.0.len(), 2);

        files.verify(changed).expect("still unchanged");

        // A file known from the start changes while the input is read.
        let early = FileRevision::consistent([project.clone()], changed, |_| {
            std::fs::write(&project, "edited").expect("external editor");
            Ok("read")
        });

        assert!(matches!(early, Err(Error::OperationInputsChanged)));

        // A file the reading turned up changes after it was read.
        let late = FileRevision::consistent([project.clone()], changed, |files| {
            files.watch(&catalog)?;
            std::fs::write(&catalog, "updated").expect("installation update");

            Ok("read")
        });

        assert!(matches!(late, Err(Error::OperationInputsChanged)));

        // A watched file that appears or goes away is a change as well.
        let missing = directory.path().join("keys.knxkeys");
        let appeared = FileRevision::consistent([missing.clone()], changed, |_| {
            std::fs::write(&missing, "exported").expect("keyring export");
            Ok("read")
        });

        assert!(matches!(appeared, Err(Error::OperationInputsChanged)));

        // The reading's own failure is the failure, not a changed input.
        let failed: Result<((), FileRevision)> =
            FileRevision::consistent([project], changed, |_| Err(Error::NoPackageStore));

        assert!(matches!(failed, Err(Error::NoPackageStore)));
    }
}
