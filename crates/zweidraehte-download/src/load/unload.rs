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

use super::record::Record;
use super::target::Access;
use super::task::{DeviceTask, TaskRequest};
use super::{LoadCallbacks, LoadError, LoadStage, Target};
use crate::access::{
    DeviceManagement, InterfaceControl, NetworkConfiguration, ObjectSelector, ProgrammingModeScan, ToolAccess,
};
use crate::build::{BuildInput, FACTORY_RESET, OnlineFacts, RESET_INDIVIDUAL_ADDRESS, RESET_TO_DEFAULT, build_unload};
use crate::interp::{NO_ACCESS_KEY, Session};
use crate::path::BroadcastForm;
use crate::procedure::Procedure;
use crate::profile::{DeviceAccess, ResourceName};
use crate::{DownloadOptions, Image};
use zweidraehte_ets_files::schema::LoadControl;

/// How often a device readdressed in programming mode is asked whether it
/// left programming mode after its restart.
const PROGRAMMING_MODE_CHECKS: usize = 4;

/// Unload a device: its application and, where asked for, its network
/// configuration.
pub struct Unload<'n, N, C> {
    options: DownloadOptions,
    network: &'n mut N,
    callbacks: &'n mut C,
}

impl<'n, N: NetworkConfiguration, C: LoadCallbacks> Unload<'n, N, C> {
    /// Unload the parts selected by `options`. `APPLICATION` removes the
    /// application. `NETWORK_CONFIGURATION` also restores the unloaded individual
    /// address. On unload, `LOCK_DEVICE` clears access keys so the next owner does
    /// not need them.
    ///
    /// Use `network` to restore the address. Use `callbacks` for progress and for an
    /// access key when the project has none.
    pub fn new(options: DownloadOptions, network: &'n mut N, callbacks: &'n mut C) -> Self {
        Self { options, network, callbacks }
    }
}

impl<N, C> super::task::sealed::Sealed for Unload<'_, N, C> {}

impl<N: NetworkConfiguration, C: LoadCallbacks> DeviceTask for Unload<'_, N, C> {
    type Output = ();

    // An unload reads and writes the device as a load does, so the
    // device's quirks hold for it too, and it reports the ones it acted
    // on as a load does.
    async fn perform<D: ToolAccess>(
        self,
        link: &mut super::link::DeviceLink<'_, D>,
        record: &mut Record,
    ) -> Result<(), LoadError> {
        let request = link.request();
        let unloaded = async {
            // A device left with a tool key is unloaded securely, in
            // frames the way to it has to carry.
            if record.state().loaded_key.key().is_some() {
                link.require(super::link::SECURED_FRAME_APDU).await?;
            }

            // The way of a tool behind its own RF Multi coupler is put on
            // fast frames before the device is connected to.
            link.before_device_work().await;

            // An unload raises no warnings of its own: the only ones it
            // reports are the quirks it acted on, after the procedure.
            // It does not look for a key, so it asks for no certificate.
            // A device left with a tool key is managed securely under it.
            //
            // The session is not told the device's address: an unload
            // procedure runs as written wherever the device sits.
            let session = Session::of(request.device, record.state().credential())
                .with_quirks(record.quirks().clone())
                .with_access_key(request.access_key);

            self.callbacks.progress(LoadStage::Connecting);

            let target = link.open(session).await?;
            let unloading = Unloading {
                target,
                network: self.network,
                callbacks: self.callbacks,
                record: &mut *record,
                request,
                options: self.options,
            };

            unloading.run().await
        }
        .await;

        record.report_quirks();

        unloaded
    }
}

// ================================================================================
// Over the connection
// ================================================================================

/// An unload over its connection to the device.
struct Unloading<'s, 'l, D, N, C> {
    target: Target<'s, super::link::DeviceLink<'l, D>>,
    network: &'s mut N,
    callbacks: &'s mut C,
    record: &'s mut Record,
    request: TaskRequest<'l>,
    options: DownloadOptions,
}

impl<D: ToolAccess, N: NetworkConfiguration, C: LoadCallbacks> Unloading<'_, '_, D, N, C> {
    /// Unload the device's own part and, where asked for, return the device
    /// to its unloaded address.
    async fn run(mut self) -> Result<(), LoadError> {
        let access = self.target.authorize_for_download(self.request.access_key, self.callbacks).await?;
        self.record.access_key_supplied(access.and_then(|access| access.supplied_key()));

        // A mask without an unload procedure (line couplers) has only its
        // address to unload.
        let mut procedure = build_unload(&BuildInput {
            device: self.request.device,
            profile: &self.target.profile,
            options: self.options,
            access: DeviceAccess::Remote,
            // The procedure is built for the device as it says it is managed.
            online: &OnlineFacts { management_style: self.target.session.management_style(), ..Default::default() },
        })?;

        // The task opened the connection and goes on with it, so the procedure
        // neither opens nor closes it.
        if let Some(procedure) = &mut procedure {
            procedure.strip_outer_connection();
        }

        if let Some(procedure) = &procedure {
            let callbacks = &mut *self.callbacks;
            self.target
                .execute(procedure, &mut Image::new(), &mut |control, of, step| {
                    callbacks.progress(LoadStage::Executing { control, of, step })
                })
                .await?;
        }

        let network_configuration = self.options.intersects(DownloadOptions::NETWORK_CONFIGURATION);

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
        if super::security::secure_capable(self.request.device) {
            if factory_reset {
                self.record.runs_plainly();
            } else if resets.contains(&RESET_TO_DEFAULT) && self.record.state().loaded_key.key().is_some() {
                self.record.key_unknown();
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
            && (self.options.contains(DownloadOptions::LOCK_DEVICE) || key.supplied)
            && key.value != NO_ACCESS_KEY
            && !keys_reset
            && self.target.session.is_connected()
        {
            self.target.unlock(level).await?;
        }

        // Only a restart ends the shared connection inside the procedure, and a
        // restart also ends programming mode.
        let restarted = procedure.is_some() && !self.target.session.is_connected();

        if network_configuration && !address_reset {
            self.callbacks.progress(LoadStage::ResettingAddress);
            let ip = self.request.device.is_ip_enabled();

            // The address goes back by broadcast, through couplers opened for
            // ordinary broadcasts only: the unloaded device keeps its domain.
            // They are opened once the device's own part is over, and closed
            // whatever comes of the broadcast.
            let path = self.request.path.for_broadcast(false);
            let mut opened = false;
            let broadcast_path = path.opens_any().then_some(&path);
            let reset = self.reset_address(restarted, ip, broadcast_path, &mut opened).await;

            if opened {
                let _ = self.network.close_path().await;
            }

            reset?;
        } else {
            if !restarted {
                self.target.set_programming_mode(false).await?;
                self.target.device.disconnect().await?;
            }

            self.device_part_done();
        }

        if network_configuration {
            self.record.network_configuration_unloaded();
        }

        Ok(())
    }

    /// Record application unload before the address broadcast. A later addressing
    /// failure must preserve the successfully completed application unload.
    fn device_part_done(&mut self) {
        if self.options.intersects(DownloadOptions::APPLICATION) {
            self.record.application_unloaded();
        }
    }

    /// Restore the unloaded individual address defined by the device mask.
    async fn reset_address(
        &mut self,
        restarted: bool,
        ip: bool,
        broadcast_path: Option<&crate::path::OpenedPath>,
        opened: &mut bool,
    ) -> Result<(), LoadError> {
        // The procedure may have ended its connection.
        self.target.resume().await?;

        let unloaded = IndividualAddress(self.target.profile.unloaded_individual_address().to_be_bytes());

        if ip {
            self.clear_additional_addresses().await;
        }

        let serial = self
            .target
            .named_resource(ResourceName::DeviceSerialNumber, true)
            .await?
            .and_then(|bytes| <[u8; 6]>::try_from(bytes).ok())
            .filter(usable_serial);

        match serial {
            Some(serial) => {
                // A restart already ended programming mode.
                if !restarted {
                    self.target.set_programming_mode(false).await?;
                }

                self.target.device.disconnect().await?;
                self.device_part_done();

                if let Some(path) = broadcast_path {
                    self.network.open_path(path).await?;
                    *opened = true;
                }

                self.network.write_address_by_serial(serial, unloaded, None).await?;
            }
            None => {
                self.target.set_programming_mode(true).await?;
                self.target.device.disconnect().await?;
                self.device_part_done();

                if let Some(path) = broadcast_path {
                    self.network.open_path(path).await?;
                    *opened = true;
                }

                self.network.write_address(unloaded).await?;
                self.network.restart_device(unloaded).await?;

                let mut left = false;

                for _ in 0..PROGRAMMING_MODE_CHECKS {
                    let scan = self
                        .network
                        .programming_mode_devices(ProgrammingModeScan::Address, 0, BroadcastForm::Ordinary)
                        .await?;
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
    async fn clear_additional_addresses(&mut self) {
        let target = &mut self.target;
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

/// The IP parameter object and its additional individual addresses.
const IP_PARAMETERS: u16 = 11;
const ADDITIONAL_ADDRESSES: u16 = 53;

/// Whether a serial number can address the device: one that names
/// several devices would take the address from all of them.
fn usable_serial(serial: &[u8; 6]) -> bool {
    !crate::serials::is_shared(serial)
}
