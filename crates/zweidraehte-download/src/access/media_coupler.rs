//! Telling an RF media coupler how to send.
//!
//! A tool on another medium reaches an RF device through a media coupler,
//! which sends the tool's frames on to RF. RF Multi has three kinds of
//! frames, and a device hears only some of them: an RF Ready device the
//! RF Ready kind, an RF Multi device the fast kind, and one that receives
//! slowly only the slow kind while it runs. So the coupler is told which
//! kind to send, apart for frames to one device and for broadcasts
//! ([`DeviceManagement::set_rf_coupler_frames`]), and it keeps what it
//! was told until it is told otherwise (AN186 2.3.3.3).
//!
//! [`MediaCoupler`] says when it is told what:
//!
//! ```text
//! before the device is searched for      unicast Ready          an RF Multi coupler only
//! once the device is found               both: what it hears    unless Ready to a plain coupler
//! once the device was made RF Multi      both: Fast
//! before a task's first transport
//!   connection                            unicast: what it hears unless Ready to a plain coupler
//! before every connection of a task      unicast: what it hears
//! around waking a slow receiver          unicast Fast, Slow where nothing answered, Fast again
//! ```
//!
//! A coupler that is no RF Multi coupler has no such control and says so.
//! That is as good where it was asked for RF Ready frames, which are all
//! it sends, and a failure where it was asked for another kind.

use zweidraehte_ets_files::schema::{RfCapabilities, RfReception, RfTransmission};
use zweidraehte_project::{DomainAddress, Medium};
use zweidraehte_proto::address::IndividualAddress;

use super::{AccessErrorKind, AccessResult, DeviceManagement};
use crate::path::PathCoupler;
use crate::provider::Device;

/// A kind of RF frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RfFrames {
    /// RF Ready frames.
    Ready,
    /// The fast frames of RF Multi.
    Fast,
    /// RF Multi Slow frames for slow receivers. Couplers use Fast frames for
    /// broadcasts because RF does not define a slow broadcast.
    Slow,
}

impl RfFrames {
    /// Infer the device's frame format from its receive capability, falling back to
    /// its transmit capability. Return `None` if neither is declared.
    pub(crate) fn heard_by(rf: &RfCapabilities) -> Option<Self> {
        match (rf.receives, rf.sends) {
            (Some(RfReception::Slow), _) => Some(Self::Slow),
            (Some(RfReception::ReadyFast), _) => Some(Self::Fast),
            (Some(RfReception::Ready), _) => Some(Self::Ready),
            (None, Some(RfTransmission::Ready)) => Some(Self::Ready),
            (None, Some(_)) => Some(Self::Fast),
            (None, None) => None,
        }
    }

    /// The frames a device answers a search in: never the slow kind,
    /// since a device that is searched for receives fast.
    fn answered_by(rf: &RfCapabilities) -> Option<Self> {
        rf.receives.map(|receives| if receives == RfReception::Ready { Self::Ready } else { Self::Fast })
    }
}

/// The media coupler a tool reaches an RF device through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MediaCoupler {
    address: IndividualAddress,
    /// Whether the coupler supports RF Multi frame selection.
    multi: bool,
}

impl MediaCoupler {
    /// The media coupler on the way to `device`: the coupler of the
    /// device's own RF segment, which is the last one a frame passes on
    /// its way down. None for a device that is not on RF, and for a tool
    /// that reaches the device by radio in the device's own RF domain.
    // TODO: an RF tool in another RF domain passes its own media coupler
    // first, which is told too. No tool here is on RF.
    pub(crate) fn of(couplers: &[PathCoupler], device: &Device, by_radio: bool) -> Option<Self> {
        let on_rf = matches!(device.topology.domain_address, Some(DomainAddress::Rf(_)));
        let last = couplers.last().filter(|last| last.downwards && last.secondary == Medium::Rf)?;
        (on_rf && !by_radio).then_some(Self { address: last.address, multi: last.features.rf_multi })
    }

    /// Tell the coupler. One that has no such control is taken at its
    /// word where only RF Ready frames were asked of it.
    async fn tell<D: DeviceManagement>(
        &self,
        device: &mut D,
        unicast: Option<RfFrames>,
        broadcast: Option<RfFrames>,
    ) -> AccessResult<()> {
        let ready_only = [unicast, broadcast].into_iter().flatten().all(|frames| frames == RfFrames::Ready);

        match device.set_rf_coupler_frames(self.address, unicast, broadcast).await {
            Err(error) if error.kind == AccessErrorKind::ResourceUnavailable && ready_only => Ok(()),
            told => told,
        }
    }

    /// Before the device is searched for: an RF Multi coupler is put back
    /// to RF Ready frames, in which the address check is sent.
    pub(crate) async fn before_search<D: DeviceManagement>(&self, device: &mut D) -> AccessResult<()> {
        match self.multi {
            true => self.tell(device, Some(RfFrames::Ready), None).await,
            false => Ok(()),
        }
    }

    /// Once the device is found: the coupler sends everything in the
    /// frames the device answers a search in. A plain coupler is not told
    /// to send what it sends anyway.
    pub(crate) async fn found<D: DeviceManagement>(&self, device: &mut D, rf: &RfCapabilities) -> AccessResult<()> {
        let Some(frames) = RfFrames::answered_by(rf) else { return Ok(()) };

        match self.multi || frames != RfFrames::Ready {
            true => self.tell(device, Some(frames), Some(frames)).await,
            false => Ok(()),
        }
    }

    /// Once the device was made an RF Multi device: everything goes out
    /// fast.
    pub(crate) async fn made_multi<D: DeviceManagement>(&self, device: &mut D) -> AccessResult<()> {
        self.tell(device, Some(RfFrames::Fast), Some(RfFrames::Fast)).await
    }

    /// Before a connection of a task: the coupler sends frames to one
    /// device in the kind this device hears. The first transport
    /// connection of a task (`first_of_task`) says it twice to an RF Multi
    /// coupler, and to any coupler that is asked for another kind than RF
    /// Ready: once for the task, once for the connection.
    pub(crate) async fn before_connection<D: DeviceManagement>(
        &self,
        device: &mut D,
        rf: &RfCapabilities,
        first_of_task: bool,
    ) -> AccessResult<()> {
        let heard = RfFrames::heard_by(rf);

        if first_of_task && (self.multi || heard.unwrap_or(RfFrames::Ready) != RfFrames::Ready) {
            self.tell(device, Some(heard.unwrap_or(RfFrames::Ready)), None).await?;
        }

        self.tell(device, heard, None).await
    }

    /// Tell the coupler to send frames to one device in `frames`,
    /// whatever comes of it: around the command that wakes a slow
    /// receiver, which is tried in any case.
    pub(crate) async fn try_unicast<D: DeviceManagement>(&self, device: &mut D, frames: RfFrames) {
        let _ = self.tell(device, Some(frames), None).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A device hears by what it receives, a search is never answered
    /// slowly, and hardware that names only how it sends is taken by that.
    #[test]
    fn the_frames_of_a_device_follow_its_hardware() {
        let rf = |receives, sends| RfCapabilities { receives, sends, multi_program: false };
        let sends = Some(RfTransmission::ReadyFastSlow);

        for (capabilities, heard, answered) in [
            (rf(Some(RfReception::Ready), sends), Some(RfFrames::Ready), Some(RfFrames::Ready)),
            (rf(Some(RfReception::ReadyFast), sends), Some(RfFrames::Fast), Some(RfFrames::Fast)),
            (rf(Some(RfReception::Slow), sends), Some(RfFrames::Slow), Some(RfFrames::Fast)),
            (rf(None, Some(RfTransmission::Ready)), Some(RfFrames::Ready), None),
            (rf(None, sends), Some(RfFrames::Fast), None),
            (rf(None, None), None, None),
        ] {
            assert_eq!(RfFrames::heard_by(&capabilities), heard, "{capabilities:?}");
            assert_eq!(RfFrames::answered_by(&capabilities), answered, "{capabilities:?}");
        }
    }
}
