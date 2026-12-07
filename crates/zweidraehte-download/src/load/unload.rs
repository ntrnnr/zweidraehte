//! The unload task: remove a device's application and, on request,
//! its network configuration.
//!
//! The device is reached under the credential it was last left with, and
//! authorized as for a download. The unload procedure comes from the
//! builder ([`crate::build::build_unload`]): one master reset on a mask that
//! confirms restarts, else the mask's Unload procedure, if it has one. The
//! procedure shares the task's connection: it runs without the `Connect`
//! it begins with and the `Disconnect` it ends with.
//!
//! What the procedure's master resets already did is not done again: a
//! factory reset or a reset of the individual address returned the device to
//! its unloaded address, and either reset to the ex-factory state left a
//! secure-capable device without the tool key it was loaded with.
//!
//! An application unload then takes the device out of programming mode,
//! unless the procedure restarted it, which already did. Unloading the
//! network configuration instead returns the device to its mask's unloaded
//! individual address, unless a master reset already did:
//!
//! - an IP device first loses its additional individual addresses, unless
//!   the tool's own interface address is one of them;
//! - a device reporting a usable serial number leaves programming mode,
//!   unless the procedure restarted it, and is readdressed by that serial
//!   number;
//! - any other device enters programming mode, is readdressed in it, and
//!   restarted at its new address, which ends programming mode; it must
//!   then stop answering as a device in programming mode.
//!
//! The device is reached under the tool key it was left with and no other:
//! an unload looks for no key. A device whose key is not known is tried
//! plainly.
//!
//! A device let in by an access key keeps that key through an unload,
//! unless the task is asked to take it away or the caller had to supply
//! it: then every level from the granted one down is given the unset key
//! again, once the procedure has run. A reset to the ex-factory state has
//! done that already.

use zweidraehte_proto::address::IndividualAddress;

use super::{
    Access, LoadCallbacks, LoadError, LoadOutcome, LoadStage, Record, Target, authorize, leave_programming_mode,
    read_resource,
};
use crate::access::{
    Credential, DeviceManagement, MemorySpace, NetworkConfiguration, ObjectSelector, ProgrammingModeScan,
};
use crate::build::{BuildInput, FACTORY_RESET, OnlineFacts, RESET_INDIVIDUAL_ADDRESS, RESET_TO_DEFAULT, build_unload};
use crate::interp::{NO_ACCESS_KEY, PropertyTypes, Session};
use crate::path::{BroadcastForm, CommunicationPath, Domain};
use crate::procedure::Procedure;
use crate::profile::{DeviceAccess, ResourceName};
use crate::provider::Device;
use crate::state::{DeviceProgrammingState, LoadedKey};
use crate::{AddressSpace, DownloadOptions, Image};
use zweidraehte_ets_files::MasterData;
use zweidraehte_ets_files::schema::LoadControl;

/// What to unload from which device.
#[derive(Debug, Clone, Copy)]
pub struct UnloadRequest<'a> {
    /// The configured device, from the provider; its first application
    /// fills the unload procedure's merge markers.
    pub device: &'a Device,
    pub master_data: &'a MasterData,
    /// `APPLICATION`, and `NETWORK_CONFIGURATION` to unload the individual
    /// address too. `LOCK_DEVICE` means its opposite here, as the bit
    /// does to other tools: the device's access keys are taken away, so
    /// that whoever gets the unloaded device next needs none.
    pub options: DownloadOptions,
    /// The device's access key, when the project knows one.
    pub access_key: Option<u32>,
    /// The couplers between the tool's interface and the device.
    pub path: &'a CommunicationPath,
    /// The medium and domain of the tool's interface, where the caller
    /// knows them. Without them a device on RF is never taken to be
    /// reached by radio, and the tool is on RF only where the path first
    /// passes a coupler upwards from RF.
    pub local: Option<Domain>,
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
    state: DeviceProgrammingState,
    callbacks: &mut C,
) -> LoadOutcome {
    // An unload reads and writes the device as a load does, so the
    // device's quirks hold for it too. It raises no warnings and so does
    // not report the ones it acted on.
    let mut record = Record::starting_from(state, request.device.product_quirks());

    if let Some(reason) = request.device.programmability.unreachable() {
        return record.ended(Err(crate::BuildError::Unprogrammable(reason).into()));
    }

    super::prepare_bus(device, &record.quirks).await;

    // The unload's connections are bounded by the path as a load's are.
    let mut bounded = super::path_apdu::Bounded::new(
        device,
        &request.path.couplers,
        request.master_data,
        request.device,
        crate::access::Tool::of(request.local, &request.path.couplers),
    );

    // A device left with a tool key is unloaded securely, in frames the
    // way to it has to carry.
    let carried = match record.state.loaded_key.key() {
        Some(_) => bounded.require(super::path_apdu::SECURED_FRAME_APDU).await,
        None => Ok(()),
    };

    // The way of a tool behind its own RF Multi coupler is put on fast
    // frames before the device is connected to.
    if carried.is_ok() {
        bounded.before_device_work().await;
    }

    let result = match carried {
        Ok(()) => unload(&mut bounded, network, request, &mut record, callbacks).await,
        Err(error) => Err(error),
    };

    // A failed unload leaves the device's connection closed, as a completed
    // one does.
    bounded.close_after(result.is_err()).await;
    record.coupler_lengths = bounded.take_reported();
    record.ended(result)
}

async fn unload<D: DeviceManagement, N: NetworkConfiguration, C: LoadCallbacks>(
    device: &mut D,
    network: &mut N,
    request: UnloadRequest<'_>,
    record: &mut Record,
    callbacks: &mut C,
) -> Result<(), LoadError> {
    // An unload raises no warnings.
    // Nor does it look for a key, so it asks for no certificate.
    let Record {
        state,
        supplied_access_key,
        supplied_fdsk: _,
        replaced: _,
        coupler_lengths: _,
        warnings: _,
        serial_unrecorded: _,
        quirks,
    } = record;

    // A device left with a tool key is managed securely under it.
    let credential =
        state.loaded_key.key().map_or(Credential::Plain, |key| Credential::secure(*key, state.serial_number));

    callbacks.progress(LoadStage::Connecting);

    let facts = device.connect(false, &credential).await?;
    let mask = crate::interp::device_mask_id(device, facts).await?;
    let profile = crate::build::device_profile(request.master_data, &mask, request.device)
        .map_err(|source| LoadError::Profile { mask: mask.clone(), source })?;
    let management_style = crate::interp::management_style(device, &profile, facts.max_apdu).await;

    if credential.is_secure() {
        device.synchronize().await?;
    }

    let mut session = Session::new(credential);
    session.connected(facts);
    session.management_style = management_style;
    session.quirks = quirks.clone();
    session.access_key = request.access_key;
    session.memory_little_endian = request.device.memory_little_endian();

    let property_types = PropertyTypes::from_master_data(request.master_data);
    let mut target = Target::new(device, &profile, &property_types, session);
    let access = authorize(target.device, target.profile, request.access_key, callbacks, quirks).await?;
    *supplied_access_key = access.and_then(|access| access.supplied_key());

    // A mask without an unload procedure (line couplers) has only its
    // address to unload.
    let mut procedure = build_unload(&BuildInput {
        device: request.device,
        profile: target.profile,
        options: request.options,
        access: DeviceAccess::Remote,
        // The procedure is built for the device as it says it is managed.
        online: &OnlineFacts { management_style: target.session.management_style, ..Default::default() },
    })?;

    // The task opened the connection and goes on with it, so the procedure
    // neither opens nor closes it.
    if let Some(procedure) = &mut procedure {
        procedure.strip_outer_connection();
    }

    if let Some(procedure) = &procedure {
        target
            .execute(procedure, &mut Image::new(), &mut |control, of, step| {
                callbacks.progress(LoadStage::Executing { control, of, step })
            })
            .await?;
    }

    let application = request.options.intersects(DownloadOptions::APPLICATION);
    let network_configuration = request.options.intersects(DownloadOptions::NETWORK_CONFIGURATION);

    // What the procedure's master resets did decides what is left to do.
    let resets = procedure.as_ref().map(master_resets).unwrap_or_default();
    let factory_reset = resets.contains(&FACTORY_RESET);
    let address_reset = factory_reset || resets.contains(&RESET_INDIVIDUAL_ADDRESS);

    // Either reset to the ex-factory state makes a secure-capable device's
    // FDSK its active key again, so the key it was loaded with is no longer
    // its key (03/05/01 §6.1.4).
    //
    // - A factory reset also switches security off (§6.3.5.4): the device
    //   holds no tool key and runs plainly.
    // - A reset that keeps the address leaves the security mode as it was.
    //   A device that ran under a tool key may still demand secure access,
    //   now under its FDSK, so its key is unknown and the next load looks
    //   for it. Keeping the stale key recorded would make that load ask
    //   about an unexpected key the unload itself caused.
    if super::security::secure_capable(request.device) {
        if factory_reset {
            state.loaded_key = LoadedKey::None;
        } else if resets.contains(&RESET_TO_DEFAULT) && state.loaded_key.key().is_some() {
            state.loaded_key = LoadedKey::Unknown;
        }
    }

    // The access keys go once the device's own part is unloaded and before
    // its address does: a device at its unloaded address is found by
    // nobody who would know its key.
    //
    // Only a key the device actually holds is taken away, on the
    // connection that key opened. A reset to the ex-factory state, with
    // or without the address, left none.
    // TODO: a procedure that restarted the device has ended that
    // connection. Tools then connect again and free what the unset key
    // lets them, which on a locked device is not the levels that matter;
    // no mask's unload procedure restarts without a reset.
    let keys_reset = factory_reset || resets.contains(&RESET_TO_DEFAULT);

    if let Some(Access { level, key: Some(key) }) = access
        && (request.options.contains(DownloadOptions::LOCK_DEVICE) || key.supplied)
        && key.value != NO_ACCESS_KEY
        && !keys_reset
        && target.session.is_connected()
    {
        unlock(target.device, level, target.profile.authorize_levels()).await?;
    }

    // What is recorded follows what was done, step by step: an unload that
    // fails on the way to the unloaded address has still unloaded the
    // application. `unloaded` records that, once the device's own part is
    // over and before anything is broadcast.
    let unloaded = |state: &mut DeviceProgrammingState| {
        if application {
            state.application_program_loaded = false;
            state.parameters_loaded = false;
            state.communication_part_loaded = false;

            // Nothing of what the last download recorded is left to build on.
            state.differential = None;
        }
    };

    // Only a restart ends the shared connection inside the procedure, and a
    // restart also ends programming mode.
    let restarted = procedure.is_some() && !target.session.is_connected();

    if network_configuration && !address_reset {
        callbacks.progress(LoadStage::ResettingAddress);

        let ip = request.device.is_ip_enabled();

        // The address goes back by broadcast, through couplers opened for
        // ordinary broadcasts only: the unloaded device keeps its domain.
        // They are opened once the device's own part is over, and closed
        // whatever comes of the broadcast.
        let path = request.path.for_broadcast(false);
        let mut opened = false;
        let broadcast_path = path.opens_any().then_some(&path);
        let reset =
            reset_address(&mut target, network, restarted, ip, broadcast_path, &mut opened, &mut || unloaded(state))
                .await;

        if opened {
            let _ = network.close_path().await;
        }

        reset?;
    } else {
        if !restarted {
            leave_programming_mode(&mut target).await?;
            target.device.disconnect().await?;
        }

        unloaded(state);
    }

    if network_configuration {
        state.individual_address_loaded = false;
        state.medium_config_loaded = false;

        // The slot is free for any device: the next one loaded there is
        // not a replacement of this one.
        state.serial_number = None;
    }

    Ok(())
}

/// Give every access level from the `granted` one to the mask's last the
/// unset key, so that the device answers anybody again.
///
/// A connection cannot change the key of a level above the one it was
/// granted, so the levels above stay as they are. A key write that fails
/// fails the unload: a device left half unlocked is not what was asked
/// for, where a load that fails to lock has still loaded.
async fn unlock<D: DeviceManagement>(device: &mut D, granted: u8, levels: u8) -> Result<(), LoadError> {
    for level in granted..levels {
        device.write_key(level, NO_ACCESS_KEY).await?;
    }

    Ok(())
}

/// The erase codes of the master resets `procedure` runs.
fn master_resets(procedure: &Procedure) -> Vec<u8> {
    procedure
        .controls()
        .iter()
        .filter_map(|control| match control.as_record() {
            Some(LoadControl::LdCtrlMasterReset(reset)) => Some(reset.erase_code),
            _ => None,
        })
        .collect()
}

/// Restore the unloaded individual address defined by the device mask.
async fn reset_address<D: DeviceManagement, N: NetworkConfiguration>(
    target: &mut Target<'_, D>,
    network: &mut N,
    restarted: bool,
    ip: bool,
    broadcast_path: Option<&crate::path::OpenedPath>,
    opened: &mut bool,
    device_done: &mut dyn FnMut(),
) -> Result<(), LoadError> {
    // The procedure may have ended its connection.
    if !target.session.is_connected() {
        let facts = target.device.connect(false, &target.session.credential).await?;
        target.session.management_style =
            crate::interp::management_style(target.device, target.profile, facts.max_apdu).await;

        if target.session.is_secure() {
            target.device.synchronize().await?;
        }

        crate::interp::authorize_connection(
            target.device,
            target.profile,
            target.session.access_key,
            &target.session.quirks,
        )
        .await?;
        target.session.connected(facts);
    }

    let unloaded = IndividualAddress(target.profile.unloaded_individual_address().to_be_bytes());

    if ip {
        clear_additional_addresses(target).await;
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
            device_done();

            if let Some(path) = broadcast_path {
                network.open_path(path).await?;
                *opened = true;
            }

            network.write_address_by_serial(serial, unloaded, None).await?;
        }
        None => {
            enter_programming_mode(target).await?;
            target.device.disconnect().await?;
            device_done();

            if let Some(path) = broadcast_path {
                network.open_path(path).await?;
                *opened = true;
            }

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

/// Unset the IP parameter object's additional individual addresses (the
/// tunnelling addresses): each becomes `FFFFh`. They stay as they are where
/// the tool's own interface address is one of them, since the tool then
/// reaches the bus through this very device. A device without them, or
/// refusing any step, is left as it is: the unload goes on.
async fn clear_additional_addresses<D: DeviceManagement>(target: &mut Target<'_, D>) {
    let cleared: Result<(), LoadError> = async {
        let index = target.locate_object(IP_PARAMETERS, 0).await?;
        let object = ObjectSelector::Index(index);
        let count = target.device.read_property(object, ADDITIONAL_ADDRESSES, 0, 1, 2).await?;

        let count = count.get(..2).map_or(0, |count| u16::from_be_bytes([count[0], count[1]]));
        if count == 0 {
            return Ok(());
        }

        let addresses = target.device.read_property(object, ADDITIONAL_ADDRESSES, 1, count, 2).await?;

        let own = target.device.interface_address();
        if addresses.chunks_exact(2).any(|address| own == Some(IndividualAddress([address[0], address[1]]))) {
            return Ok(());
        }

        let unset = vec![0xFF; usize::from(count) * 2];
        target.device.write_property(object, ADDITIONAL_ADDRESSES, 1, count, &unset, true).await?;

        Ok(())
    }
    .await;

    // Nothing later depends on these addresses.
    let _ = cleared;
}

/// The IP parameter object and its additional individual addresses.
const IP_PARAMETERS: u16 = 11;
const ADDITIONAL_ADDRESSES: u16 = 53;

/// Whether a serial number can address the device: one that names
/// several devices would take the address from all of them.
fn usable_serial(serial: &[u8; 6]) -> bool {
    !crate::serials::is_shared(serial)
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
            let status = target.read_memory(MemorySpace::Standard, address, 1).await?;
            let mut value = (status.first().copied().unwrap_or(0) & !0x80) | 0x01;

            if !value.count_ones().is_multiple_of(2) {
                value |= 0x80;
            }

            if status.first() != Some(&value) {
                target.write_memory(MemorySpace::Standard, address, &[value], true).await?;
            }
        }
    }

    Ok(())
}
