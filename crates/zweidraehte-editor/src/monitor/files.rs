//! Recordings in files.
//!
//! Only what the interface delivered is written, and when. What was decrypted
//! is not: a load of a secured device has the keys of the installation in it.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::Path;

use thiserror::Error;

use super::recording::Recording;

mod log;
mod pcapng;

/// What a recording can be written as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CaptureFormat {
    /// The XML telegram log of KNX, which can be opened again.
    Log,
    /// For network analysers. It is only written: a file of theirs can have
    /// anything in it.
    Pcapng,
}

/// Why a file has no recording.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CaptureFileError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("This is not a KNX telegram log")]
    NotALog,
    #[error("The telegram log is damaged at octet {position}: {reason}")]
    Damaged { position: u64, reason: String },
}

/// What was in a file.
#[derive(Debug, Clone)]
pub(super) struct Opened {
    pub recording: Recording,
    pub skipped: usize,
}

impl CaptureFormat {
    /// The usual ending of the file name.
    pub fn extension(self) -> &'static str {
        match self {
            Self::Log => "xml",
            Self::Pcapng => "pcapng",
        }
    }
}

impl Recording {
    /// Write everything into `file`. One that is there is replaced once the new
    /// one is complete.
    pub fn save(&self, file: &Path, format: CaptureFormat) -> Result<(), CaptureFileError> {
        let contents = match format {
            CaptureFormat::Log => log::write(self).into_bytes(),
            CaptureFormat::Pcapng => pcapng::write(self),
        };

        let mut unfinished = OsString::from(file);
        unfinished.push(".part");
        let written = fs::write(&unfinished, contents).and_then(|()| fs::rename(&unfinished, file));
        if written.is_err() {
            // The first error says more than one about the remains.
            let _ = fs::remove_file(&unfinished);
        }

        Ok(written?)
    }
}

/// Read a [`CaptureFormat::Log`], up to `limit` entries of its end.
pub(super) fn open(file: &Path, limit: usize) -> Result<Opened, CaptureFileError> {
    let contents = String::from_utf8(fs::read(file)?).map_err(|_| CaptureFileError::NotALog)?;

    log::read(&contents, limit)
}
