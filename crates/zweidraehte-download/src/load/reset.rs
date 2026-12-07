//! Restart the device once using its recorded credentials. A restart preserves the
//! application and programming record.
//!
//! For a secure-capable product or a mask that confirms restart, use master reset
//! with erase code 1. This preserves device data and returns a confirmation before
//! restart. Other devices use basic restart. The task requires no access-level
//! authorization and does not wait for the device to come back online.

use super::{LoadError, path_apdu};
use crate::access::{Credential, DeviceManagement};
use crate::path::{CommunicationPath, Domain};
use crate::provider::Device;
use crate::state::DeviceProgrammingState;
use zweidraehte_ets_files::MasterData;

/// The device to restart.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct ResetRequest<'a> {
    /// The configured device, from the provider: its product says whether
    /// it can be secured, and its ceiling bounds the connection.
    pub device: &'a Device,
    pub master_data: &'a MasterData,
    /// The couplers between the tool's interface and the device.
    pub path: &'a CommunicationPath,
    /// The medium and domain of the tool's interface, where the caller
    /// knows them ([`Self::with_interface`]). Without them a device on RF
    /// is never taken to be reached by radio, and the tool is on RF only
    /// where the path first passes a coupler upwards from RF.
    pub local: Option<Domain>,
}

impl<'a> ResetRequest<'a> {
    pub fn new(device: &'a Device, master_data: &'a MasterData, path: &'a CommunicationPath) -> Self {
        Self { device, master_data, path, local: None }
    }

    /// The same request from a tool whose interface is on `local`.
    #[must_use]
    pub fn with_interface(mut self, local: Domain) -> Self {
        self.local = Some(local);
        self
    }
}

/// The erase code of a master reset that erases nothing: a restart the
/// device confirms.
const CONFIRMED_RESTART: u8 = 1;

/// Restart the device behind `device`, which `state` says how to reach.
///
/// # Errors
///
/// [`LoadError::InsufficientApduLength`] where the device was left with a
/// tool key and the way to it does not carry a secured restart. Any
/// failure of the connection or of the restart itself.
pub async fn reset_device<D: DeviceManagement>(
    device: &mut D,
    request: ResetRequest<'_>,
    state: &DeviceProgrammingState,
) -> super::TaskOutcome<()> {
    if let Some(reason) = request.device.programmability.unreachable() {
        return super::TaskOutcome::unsent(Err(crate::BuildError::Unprogrammable(reason).into()));
    }

    super::prepare_bus(device, &request.device.product_quirks()).await;

    let mut bounded = path_apdu::Bounded::new(
        device,
        &request.path.couplers,
        request.master_data,
        request.device,
        crate::access::Tool::of(request.local, &request.path.couplers),
    );
    let result = reset(&mut bounded, request, state).await;

    // A failed reset leaves the device's connection closed, as a completed
    // one does.
    bounded.close_after(result.is_err()).await;
    let coupler_lengths = bounded.take_reported();

    super::TaskOutcome { result, coupler_lengths, association_entry_size: None }
}

async fn reset<D: DeviceManagement>(
    device: &mut path_apdu::Bounded<'_, D>,
    request: ResetRequest<'_>,
    state: &DeviceProgrammingState,
) -> Result<(), LoadError> {
    // A device left with a tool key is restarted securely, in frames the
    // way to it has to carry.
    let credential =
        state.loaded_key.key().map_or(Credential::Plain, |key| Credential::secure(*key, state.serial_number));

    if credential.is_secure() {
        device.require(path_apdu::SECURED_RESTART_APDU).await?;
    }

    let facts = device.connect(false, &credential).await?;
    let mask = crate::interp::device_mask_id(device, facts).await?;
    let profile = crate::build::device_profile(request.master_data, &mask, request.device)
        .map_err(|source| LoadError::Profile { mask: mask.clone(), source })?;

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

    device.disconnect().await?;

    Ok(())
}
