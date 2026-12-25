//! Restart the device once using its recorded credentials. A restart preserves the
//! application and programming record.
//!
//! For a secure-capable product or a mask that confirms restart, use master reset
//! with erase code 1. This preserves device data and returns a confirmation before
//! restart. Other devices use basic restart. The task requires no access-level
//! authorization and does not wait for the device to come back online.

use super::record::Record;
use super::task::{DeviceTask, TaskRequest};
use super::{LoadError, link};
use crate::access::{DeviceManagement, ToolAccess};
use crate::state::DeviceProgrammingState;

/// The erase code of a master reset that erases nothing: a restart the
/// device confirms.
const CONFIRMED_RESTART: u8 = 1;

/// Restart the device using the recorded credentials. Return the starting
/// programming state because restart preserves the device's configuration.
///
/// # Errors
///
/// Return [`LoadError::InsufficientApduLength`] if the route cannot carry a secured
/// restart for a device with a recorded tool key. Connection and restart failures
/// also propagate.
#[derive(Debug, Clone, Copy, Default)]
pub struct Reset;

impl super::task::sealed::Sealed for Reset {}

impl DeviceTask for Reset {
    type Output = ();

    async fn perform<D: ToolAccess>(
        self,
        link: &mut link::DeviceLink<'_, D>,
        record: &mut Record,
    ) -> Result<(), LoadError> {
        let request = link.request();

        reset(link, request, record.state()).await
    }
}

async fn reset<D: ToolAccess>(
    device: &mut link::DeviceLink<'_, D>,
    request: TaskRequest<'_>,
    state: &DeviceProgrammingState,
) -> Result<(), LoadError> {
    // A device left with a tool key is restarted securely, in frames the
    // way to it has to carry.
    let credential = state.credential();

    if credential.is_secure() {
        device.require(link::SECURED_RESTART_APDU).await?;
    }

    // A restart needs no target: the device is not asked how it is
    // managed, and nothing is read from it or written to it.
    let facts = device.connect(false, &credential).await?;
    let profile = device.identify(facts).await?;

    if credential.is_secure() {
        device.synchronize().await?;
    }

    // TODO: warn where the device's sequence number is close to its end,
    // as a restart does not bring it back; no task reports the number a
    // synchronisation found.
    if super::security::secure_capable(request.device) || profile.supports_confirmed_restart() {
        device.master_reset(CONFIRMED_RESTART, 0).await?;
    } else {
        device.restart().await?;
    }

    // The restart is done. If the device carries the connection of the tool, it
    // can be gone before the connection to it is closed.
    let _ = device.disconnect().await;

    Ok(())
}
