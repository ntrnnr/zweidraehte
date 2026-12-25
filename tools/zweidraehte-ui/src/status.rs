//! The programming status of devices, as the tables, the search folder and
//! the properties show it: which parts a device holds as the project says
//! them, and when it was last loaded.
//!
//! It is calculated on another thread after each edit. Until the new one is
//! there the last one is shown, so that the columns do not go blank with every
//! edit.

use chrono::{DateTime, Local};
use zweidraehte_editor::Session;
use zweidraehte_project::{DeviceProgrammingStatus, ProjectDevice, ProjectDeviceId};

use crate::icons;
use crate::language::texts;
use crate::table::Cell;

/// The parts in the order they are shown in, each with whether the device
/// holds it, or `None` where that is not known.
///
/// Of a device that cannot be built only the address can be compared.
fn parts(session: &Session, id: &ProjectDeviceId) -> [Option<bool>; 5] {
    let editor = session.editor();
    let status = editor.last_programming_status(id);
    let of_build = status.filter(|_| editor.last_unbuildable_reason(id).is_none());
    let built = |part: fn(DeviceProgrammingStatus) -> bool| of_build.map(part);

    [
        status.map(|status| status.individual_address),
        built(|status| status.application_program),
        built(|status| status.parameters),
        built(|status| status.group_communication),
        built(|status| status.medium_configuration),
    ]
}

/// Whether some part of `device` has to be programmed. `None` where nothing
/// is known, or nothing certain. A device that is left out of the project's
/// operations never has to be, and one without an address cannot be.
pub fn is_outdated(session: &Session, device: &ProjectDevice) -> Option<bool> {
    if !device.is_on_bus() {
        return None;
    }
    let parts = parts(session, &device.id);

    if parts.contains(&Some(false)) {
        return Some(true);
    }

    (!parts.contains(&None)).then_some(false)
}

/// The cells of the five columns.
pub fn cells(session: &Session, device: &ProjectDevice) -> [Cell; 5] {
    if !device.is_on_bus() {
        return [(); 5].map(|()| Cell::text(""));
    }

    // Sorting by one of them brings up what is to be programmed.
    parts(session, &device.id).map(|part| match part {
        Some(false) => Cell::numbered_icon(0, icons::NOT_LOADED),
        None => Cell::numbered_icon(1, icons::NOT_KNOWN),
        Some(true) => Cell::numbered_icon(2, icons::LOADED),
    })
}

/// The status in words, with the reason where there is none.
pub fn summary(session: &Session, device: &ProjectDevice) -> String {
    let editor = session.editor();

    if !device.active {
        return String::new();
    }
    if device.address.is_none() {
        return texts().cannot_be_loaded.to_owned();
    }
    if let Some(error) = editor.status().and_then(|status| status.error.as_deref()) {
        return (texts().status_failed)(error);
    }
    if let Some(reason) = editor.last_unbuildable_reason(&device.id) {
        return (texts().cannot_be_built)(reason);
    }

    let parts = parts(session, &device.id);
    if parts.contains(&None) {
        return texts().not_calculated_yet.to_owned();
    }

    let outdated: Vec<&str> =
        parts.iter().zip(texts().parts).filter(|(part, _)| **part == Some(false)).map(|(_, name)| name).collect();

    let summary = if outdated.is_empty() {
        texts().is_up_to_date.to_owned()
    } else {
        (texts().is_outdated)(&outdated.join(", "))
    };

    // Nobody asked the device yet, so it says whose word this is.
    if editor.is_imported_status(&device.id) { format!("{summary} ({})", texts().says_ets) } else { summary }
}

/// When the device was last loaded, by the clock of the user.
pub fn last_download(session: &Session, id: &ProjectDeviceId) -> Option<String> {
    shown_time(session.editor().loaded_at(id)?)
}

/// A time in seconds since the Unix epoch, by the clock of the user.
pub fn shown_time(seconds: i64) -> Option<String> {
    let time = DateTime::from_timestamp(seconds, 0)?;

    Some(time.with_timezone(&Local).format(texts().date_format).to_string())
}

pub fn last_download_cell(session: &Session, id: &ProjectDeviceId) -> Cell {
    match (session.editor().loaded_at(id), last_download(session, id)) {
        (Some(seconds), Some(text)) => Cell::numbered(seconds.unsigned_abs(), text),
        _ => Cell::text(""),
    }
}
