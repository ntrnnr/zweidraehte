//! Switch a device's programming mode on or off, as its programming button
//! would.
//!
//! The mode is switched in the realisation the device's mask names for it
//! ([`Target::set_programming_mode`]): a bit of a memory octet on the
//! older masks, a property on the newer ones. Some masks keep it behind an
//! access level, so the connection is authorized as for a download, with
//! the device's access key where the project has one. Nothing else is
//! read or written, and nothing on record about the device changes.

use super::record::Record;
use super::task::DeviceTask;
use super::{LoadCallbacks, LoadError, LoadStage, link};
use crate::access::{DeviceManagement, ToolAccess};
use crate::interp::Session;

/// Switch the device's programming mode on or off.
///
/// # Errors
///
/// [`LoadError::Unsupported`] for switching the mode on where the device's
/// mask names no realisation of it. [`LoadError::AccessDenied`] where no
/// key the task has lets it in. Connection and write failures propagate.
pub struct ProgrammingMode<'c, C> {
    on: bool,
    callbacks: &'c mut C,
}

impl<'c, C: LoadCallbacks> ProgrammingMode<'c, C> {
    /// Switch the mode `on` or off. Use `callbacks` for progress, and for
    /// an access key where the project has none the device accepts.
    pub fn new(on: bool, callbacks: &'c mut C) -> Self {
        Self { on, callbacks }
    }
}

impl<C> super::task::sealed::Sealed for ProgrammingMode<'_, C> {}

impl<C: LoadCallbacks> DeviceTask for ProgrammingMode<'_, C> {
    type Output = ();

    async fn perform<D: ToolAccess>(
        self,
        link: &mut link::DeviceLink<'_, D>,
        record: &mut Record,
    ) -> Result<(), LoadError> {
        let request = link.request();

        // A device left with a tool key is managed securely under it, in
        // frames the way to it has to carry.
        let credential = record.state().credential();
        if credential.is_secure() {
            link.require(link::SECURED_FRAME_APDU).await?;
        }

        // The way of a tool behind its own RF Multi coupler is put on fast
        // frames before the device is connected to, as for any other task
        // that writes to the device.
        link.before_device_work().await;

        let session = Session::of(request.device, credential)
            .with_quirks(record.quirks().clone())
            .with_access_key(request.access_key);

        self.callbacks.progress(LoadStage::Connecting);

        let mut target = link.open(session).await?;
        let access = target.authorize_for_download(request.access_key, self.callbacks).await?;
        record.access_key_supplied(access.and_then(|access| access.supplied_key()));

        target.set_programming_mode(self.on).await?;
        target.device.disconnect().await?;

        Ok(())
    }
}
