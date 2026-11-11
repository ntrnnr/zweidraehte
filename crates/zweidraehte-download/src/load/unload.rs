//! The unload task: remove a device's application and, on request,
//! its network configuration.
//!
//! The device is reached under the credential it was last left with, and
//! authorized as for a download. The unload procedure comes from the
//! builder ([`crate::build::build_unload`]): one master reset on a mask that
//! confirms restarts, else the mask's Unload procedure, if it has one. The
//! procedure shares the task's connection.
//!
//! An application unload then takes the device out of programming mode,
//! unless the procedure restarted it, which already did. Unloading the
//! network configuration instead returns the device to its mask's unloaded
//! individual address, unless a factory reset already did:
//!
//! - an IP device first loses its additional individual addresses;
//! - a device reporting a usable serial number leaves programming mode,
//!   unless the procedure restarted it, and is readdressed by that serial
//!   number;
//! - any other device enters programming mode, is readdressed in it, and
//!   restarted at its new address, which ends programming mode; it must
//!   then stop answering as a device in programming mode.

use zweidraehte_proto::address::IndividualAddress;

use super::{
    LoadCallbacks, LoadError, LoadOutcome, LoadStage, Target, authorize, leave_programming_mode, read_resource,
};
use crate::access::{
    Credential, DeviceManagement, MemorySpace, NetworkConfiguration, ObjectSelector, ProgrammingModeScan,
};
use crate::build::{BuildInput, OnlineFacts, build_unload};
use crate::interp::{PropertyTypes, Session};
use crate::path::{BroadcastForm, CommunicationPath};
use crate::profile::{DeviceAccess, ResourceName};
use crate::provider::Device;
use crate::state::DeviceProgrammingState;
use crate::{AddressSpace, DownloadOptions, Image};
use zweidraehte_ets_files::MasterData;

/// What to unload from which device.
#[derive(Debug, Clone, Copy)]
pub struct UnloadRequest<'a> {
    /// The configured device, from the provider; its first application
    /// fills the unload procedure's merge markers.
    pub device: &'a Device,
    pub master_data: &'a MasterData,
    /// `APPLICATION`, and `NETWORK_CONFIGURATION` to unload the individual
    /// address too.
    pub options: DownloadOptions,
    /// The device's access key, when the project knows one.
    pub access_key: Option<u32>,
    /// The couplers between the tool's interface and the device.
    pub path: &'a CommunicationPath,
}

/// How often a device readdressed in programming mode is asked whether it
/// left programming mode after its restart.
const PROGRAMMING_MODE_CHECKS: usize = 4;

/// The BCU programming mode byte, where a mask names no `ProgrammingMode`
/// resource.
const BCU_PROGRAMMING_MODE: u32 = 0x60;

/// Unload `request` from the device behind `device`, starting from `state`.
pub async fn unload_device<D: DeviceManagement, N: NetworkConfiguration, C: LoadCallbacks>(
    device: &mut D,
    network: &mut N,
    request: UnloadRequest<'_>,
    mut state: DeviceProgrammingState,
    callbacks: &mut C,
) -> LoadOutcome {
    // A failed unload leaves the device's connection closed, as a completed
    // one does.
    let mut supplied_access_key = None;

    // The unload's connections are bounded by the path as a load's are.
    // TODO: a tool in the device's own RF domain; the request names no
    // interface domain.
    let mut bounded = super::path_apdu::Bounded::new(
        device,
        &request.path.couplers,
        request.master_data,
        request.device.max_apdu,
        false,
    );

    // A device left with a tool key is unloaded securely, in frames the
    // way to it has to carry.
    let carried = match state.loaded_key.key() {
        Some(_) => bounded.require(super::path_apdu::SECURED_FRAME_APDU).await,
        None => Ok(()),
    };

    let result = match carried {
        Ok(()) => unload(&mut bounded, network, request, &mut state, &mut supplied_access_key, callbacks).await,
        Err(error) => Err(error),
    };

    if result.is_err() && device.is_connected() {
        let _ = device.disconnect().await;
    }

    LoadOutcome { state, warnings: Vec::new(), supplied_access_key, result }
}

async fn unload<D: DeviceManagement, N: NetworkConfiguration, C: LoadCallbacks>(
    device: &mut D,
    network: &mut N,
    request: UnloadRequest<'_>,
    state: &mut DeviceProgrammingState,
    supplied_access_key: &mut Option<u32>,
    callbacks: &mut C,
) -> Result<(), LoadError> {
    // A device left with a tool key is managed securely under it.
    // TODO: reconcile security first when the loaded key is unknown.
    let credential =
        state.loaded_key.key().map_or(Credential::Plain, |key| Credential::secure(*key, state.serial_number));

    callbacks.progress(LoadStage::Connecting);

    let facts = device.connect(false, &credential).await?;
    let mask = crate::interp::device_mask_id(device, facts).await?;
    let profile = crate::build::device_profile(request.master_data, &mask, request.device)
        .map_err(|source| LoadError::Profile { mask: mask.clone(), source })?;

    if credential.is_secure() {
        device.synchronize().await?;
    }

    let mut session = Session::new(credential);
    session.connected(facts);

    let property_types = PropertyTypes::from_master_data(request.master_data);
    let mut target = Target::new(device, &profile, &property_types, session);
    let access = authorize(target.device, target.profile, request.access_key, callbacks).await?;
    *supplied_access_key = access.and_then(|access| access.supplied_key());

    // A mask without an unload procedure (line couplers) has only its
    // address to unload.
    let procedure = build_unload(&BuildInput {
        device: request.device,
        profile: target.profile,
        options: request.options,
        access: DeviceAccess::Remote,
        online: &OnlineFacts::default(),
    })?;

    if let Some(procedure) = &procedure {
        target
            .execute(procedure, &mut Image::new(), &mut |control, of| {
                callbacks.progress(LoadStage::Executing { control, of })
            })
            .await?;
    }

    let application = request.options.intersects(DownloadOptions::APPLICATION);
    let network_configuration = request.options.intersects(DownloadOptions::NETWORK_CONFIGURATION);

    // A factory reset already returned the address to the unloaded one.
    // Only a restart ends the shared connection inside the procedure, and a
    // restart also ends programming mode.
    let restarted = procedure.is_some() && !target.session.is_connected();

    if network_configuration && !target.profile.supports_confirmed_restart() {
        callbacks.progress(LoadStage::ResettingAddress);

        let ip = request.device.topology.ip.is_some();

        // The address goes back by broadcast, through couplers opened for
        // ordinary broadcasts only: the unloaded device keeps its domain.
        let path = request.path.for_broadcast(false);

        if path.opens_any() {
            network.open_path(&path).await?;
        }

        let reset = reset_address(&mut target, network, restarted, ip).await;

        if path.opens_any() {
            let _ = network.close_path().await;
        }

        reset?;
    } else if !restarted {
        leave_programming_mode(&mut target).await?;
        target.device.disconnect().await?;
    }

    if application {
        state.application_program_loaded = false;
        state.parameters_loaded = false;
        state.communication_part_loaded = false;
    }

    if network_configuration {
        state.individual_address_loaded = false;
        state.medium_config_loaded = false;
    }

    // TODO: forget the tool key a factory reset replaced with the FDSK.
    Ok(())
}

/// Restore the unloaded individual address defined by the device mask.
async fn reset_address<D: DeviceManagement, N: NetworkConfiguration>(
    target: &mut Target<'_, D>,
    network: &mut N,
    restarted: bool,
    ip: bool,
) -> Result<(), LoadError> {
    // The procedure may have ended its connection.
    if !target.session.is_connected() {
        let facts = target.device.connect(false, &target.session.credential).await?;

        if target.session.is_secure() {
            target.device.synchronize().await?;
        }

        target.session.connected(facts);
    }

    let unloaded = IndividualAddress(target.profile.unloaded_individual_address().to_be_bytes());

    if ip {
        clear_additional_addresses(target).await?;
    }

    let serial = read_resource(target, ResourceName::DeviceSerialNumber, true)
        .await?
        .and_then(|bytes| <[u8; 6]>::try_from(bytes).ok())
        .filter(usable_serial);

    match serial {
        Some(serial) => {
            // A restart already ended programming mode.
            if !restarted {
                leave_programming_mode(target).await?;
            }

            target.device.disconnect().await?;
            network.write_address_by_serial(serial, unloaded, None).await?;
        }
        None => {
            enter_programming_mode(target).await?;
            target.device.disconnect().await?;
            network.write_address(unloaded).await?;
            network.restart_device(unloaded).await?;

            let mut left = false;

            for _ in 0..PROGRAMMING_MODE_CHECKS {
                let scan =
                    network.programming_mode_devices(ProgrammingModeScan::Address, 0, BroadcastForm::Ordinary).await?;
                if !scan.iter().any(|device| device.address == unloaded) {
                    left = true;

                    break;
                }
            }

            if !left {
                return Err(LoadError::ProgrammingModeNotLeft { address: unloaded });
            }
        }
    }

    Ok(())
}

/// Zero the IP parameter object's additional individual addresses (the
/// tunnelling addresses), where any is set. A device without them, or
/// refusing to report them, is left as it is.
// TODO: the shape of the clearing write is unconfirmed: no device at hand
// reports such addresses.
async fn clear_additional_addresses<D: DeviceManagement>(target: &mut Target<'_, D>) -> Result<(), LoadError> {
    let Ok(index) = target.locate_object(IP_PARAMETERS, 0).await else {
        return Ok(());
    };

    let object = ObjectSelector::Index(index);

    let Ok(count) = target.device.read_property(object, ADDITIONAL_ADDRESSES, 0, 1, 2).await else { return Ok(()) };

    let count = count.get(..2).map_or(0, |count| u16::from_be_bytes([count[0], count[1]]));
    if count == 0 {
        return Ok(());
    }

    let addresses = target.device.read_property(object, ADDITIONAL_ADDRESSES, 1, count, 2).await?;

    if addresses.iter().any(|byte| *byte != 0) {
        target
            .device
            .write_property(object, ADDITIONAL_ADDRESSES, 1, count, &vec![0; usize::from(count) * 2], true)
            .await?;
    }

    Ok(())
}

/// The IP parameter object and its additional individual addresses.
const IP_PARAMETERS: u16 = 11;
const ADDITIONAL_ADDRESSES: u16 = 53;

/// Whether a serial number can address the device.
// TODO: also refuse manufacturers' placeholder serial
// numbers from a per-manufacturer table (`0002` and `0007` serials ending
// in `00000001` among them); only the unset values are refused here.
fn usable_serial(serial: &[u8; 6]) -> bool {
    *serial != [0; 6] && *serial != [0xFF; 6]
}

/// Switch the device's programming mode on. A memory byte is the BCU system
/// status: only its programming-mode bit changes, and bit 7 keeps the byte's
/// even parity. A mask without the resource keeps the mode in the BCU byte.
async fn enter_programming_mode<D: DeviceManagement>(target: &mut Target<'_, D>) -> Result<(), LoadError> {
    let location = target.profile.remote_resource(ResourceName::ProgrammingMode).and_then(|resource| resource.location);

    match location {
        Some(location) if location.space() != AddressSpace::StandardMemory => {
            if let Some(object) = super::property_selector(location.space(), location.object(), location.occurrence()) {
                target.device.write_property(object, location.property_id(), 1, 1, &[1], true).await?;
            }
        }
        _ => {
            let address = location.map_or(BCU_PROGRAMMING_MODE, |location| location.start());
            let status = target.device.read_memory(MemorySpace::Standard, address, 1, false).await?;
            let mut value = (status.first().copied().unwrap_or(0) & !0x80) | 0x01;

            if !value.count_ones().is_multiple_of(2) {
                value |= 0x80;
            }

            if status.first() != Some(&value) {
                target.device.write_memory(MemorySpace::Standard, address, &[value], true, false).await?;
            }
        }
    }

    Ok(())
}
