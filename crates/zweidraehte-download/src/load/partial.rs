//! Check that the installed program matches the project before a partial parameter
//! or group-table download.
//!
//! A partial download writes into an application it does not load, so the
//! device has to report that application loaded and identify it as the
//! configured one. The second application (PEI program) is checked too,
//! unless the product opts out.

use super::{LoadError, LoadWarning, Target, read_resource};
use crate::access::DeviceManagement;
use crate::profile::ResourceName;
use crate::provider::{Application, Device};

/// The load state of a loaded application.
const LOADED: u8 = 1;
/// The load state of an empty slot.
const UNLOADED: u8 = 0;

/// Why the device does not hold the configured program, or the warnings
/// it holds it with.
pub(super) type Eligibility = Result<Vec<LoadWarning>, String>;

/// Check partial eligibility. A device of another mask is an error in any
/// case; every other mismatch is reported as ineligibility for the caller
/// to turn into an error or a full download.
pub(super) async fn eligibility<D: DeviceManagement>(
    target: &mut Target<'_, D>,
    configured: &Device,
) -> Result<Eligibility, LoadError> {
    let Some(first) = configured.applications.first() else {
        return Ok(Err("the device has no application program to extend".into()));
    };

    crate::build::identity::runs_on(target.profile, first)?;

    if let Some(status) = read_resource(target, ResourceName::ApplicationLoadStatus, true).await?
        && status.first() != Some(&LOADED)
    {
        return Ok(Err(format!("the application's load state is {:02X}", status.first().copied().unwrap_or(0))));
    }

    if let Some(reported) = read_resource(target, ResourceName::ApplicationId, true).await?
        && !same_program(&reported, first)
    {
        return Ok(Err(format!("the device holds application {}", hex(&reported))));
    }

    let mut warnings = Vec::new();

    if first.options.legacy_allow_partial_download_if_ap2_mismatch().value {
        return Ok(Ok(warnings));
    }

    match configured.applications.get(1) {
        // An assigned second program must be loaded and be this one; a
        // failed read stops the download.
        Some(second) => {
            if let Some(status) = read_resource(target, ResourceName::PeiprogLoadStatus, false).await?
                && status.first() != Some(&LOADED)
            {
                return Ok(Err(format!(
                    "the second application's load state is {:02X}",
                    status.first().copied().unwrap_or(0)
                )));
            }

            if let Some(reported) = read_resource(target, ResourceName::PeiprogId, false).await?
                && !same_program(&reported, second)
            {
                return Ok(Err(format!("the device holds second application {}", hex(&reported))));
            }
        }
        // Without a second program, an empty or loaded slot is accepted; a
        // slot in another state only when it identifies no program. A
        // failed status read is ignored.
        None => {
            let status = match read_resource(target, ResourceName::PeiprogLoadStatus, true).await {
                Ok(status) => status.and_then(|status| status.first().copied()),
                Err(LoadError::Access(_)) => None,
                Err(error) => return Err(error),
            };

            match status {
                None | Some(UNLOADED) => {}
                Some(LOADED) => warnings.push(LoadWarning::UnassignedSecondApplicationLoaded),
                Some(state) => {
                    let id = read_resource(target, ResourceName::PeiprogId, true).await?;

                    if id.is_some_and(|id| id.iter().all(|byte| *byte == 0)) {
                        warnings.push(LoadWarning::UnassignedSecondApplicationState { state });
                    } else {
                        return Ok(Err(format!("the unassigned second application's load state is {state:02X}")));
                    }
                }
            }
        }
    }

    Ok(Ok(warnings))
}

/// Whether a reported identifier names `application`. A four-octet
/// identifier drops the manufacturer's high octet. Products that patch the
/// manufacturer into their task segment may report the legacy
/// manufacturer 0002 instead of their own.
fn same_program(reported: &[u8], application: &Application) -> bool {
    let id = application.identity.application_id;

    let expected = match reported.len() {
        4 => &id[1..],
        _ => &id[..],
    };
    if reported == expected {
        return true;
    }

    reported.len() == 5
        && application.options.legacy_patch_manufacturer_id_in_task_segment().value
        && reported[..2] == [0x00, 0x02]
        && reported[2..] == id[2..]
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}
