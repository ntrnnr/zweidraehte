//! Keys that go to another tool, or come from one, in a `.knxkeys` file.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

pub use zweidraehte_commissioning::KeyringImportSummary;
use zweidraehte_commissioning::ProjectCommissioningSession;
use zweidraehte_ets_files::keyring::Keyring;
use zweidraehte_project::{KeyringExport, ProjectStore, build_project_keyring};

use crate::{Error, ProjectEditor, Result};

impl ProjectEditor {
    /// Take over the keys in `file` that belong to devices, group addresses and
    /// the backbone of the project. What the project holds already stays: a
    /// different key in the file is an error, and nothing is taken over then.
    ///
    /// The keys go with the project as it is on disk, so its edits have to be
    /// saved before.
    pub fn import_keyring(&mut self, file: &Path, password: &str) -> Result<KeyringImportSummary> {
        let keyring = Keyring::load(file, password)?;
        self.check_is_saved()?;

        let mut writer = ProjectStore::open(self.path())?.into_writer()?;
        writer.check_authored(self.saved_source())?;
        if writer.keys().is_none() && writer.state().is_none() {
            writer.initialize()?;
        }

        // The session takes the project for itself again.
        let store = writer.into_store();
        let summary = ProjectCommissioningSession::begin(store)?.plan_keyring_import(&keyring)?.apply()?;
        self.invalidate_status();

        Ok(summary)
    }

    /// Write the keys of the project to `file`, under `password`. A file that
    /// is there is replaced: whoever chose it was asked.
    pub fn export_keyring(&self, file: &Path, password: &str) -> Result<()> {
        self.check_is_saved()?;

        let store = ProjectStore::open(self.path())?;
        let (Some(keys), Some(state)) = (store.keys(), store.state()) else { return Err(Error::KeysNotInitialized) };

        let name = self.path().file_stem().unwrap_or_default().to_string_lossy();
        let created_by = concat!("zweidraehte ", env!("CARGO_PKG_VERSION"));
        let export = KeyringExport::new(name, created_by, time::OffsetDateTime::now_utc());
        let keyring = build_project_keyring(store.authored(), state, keys, export)?.to_xml(password)?;

        write_secrets(file, keyring.as_bytes())
    }

    fn check_is_saved(&self) -> Result<()> {
        if self.has_unsaved_edits() { Err(Error::UnsavedEdits) } else { Ok(()) }
    }
}

/// Write `contents`, which have keys or passwords in them, to a `file` that only
/// its owner may read. A file that is there is replaced.
///
/// # Errors
///
/// The file cannot be written. One that was there is as it was.
pub fn write_secrets(file: &Path, contents: &[u8]) -> Result<()> {
    write_private(file, contents).map_err(|source| Error::Write { path: file.to_owned(), source })
}

/// Write a file that only its owner may read. It is complete before it takes
/// the place of another one.
pub(crate) fn write_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut name = OsString::from(".");
    name.push(path.file_name().ok_or(io::ErrorKind::InvalidFilename)?);
    name.push(format!(".{}.tmp", std::process::id()));
    let temporary = path.with_file_name(name);

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);

    let mut file = options.open(&temporary)?;
    let written = file.write_all(contents).and_then(|()| file.sync_all()).and_then(|()| fs::rename(&temporary, path));
    if written.is_err() {
        // It has the keys in it, and nobody is going to look for it.
        let _ = fs::remove_file(&temporary);
    }

    written
}
