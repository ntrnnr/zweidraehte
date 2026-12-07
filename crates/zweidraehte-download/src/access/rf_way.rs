//! RF frame selection during discovery and programming.
//!
//! An RF Ready interface transmits Ready frames. An RF Multi interface can select
//! Ready, Fast, or Slow frames with [`InterfaceControl::set_interface_frames`]. RF
//! Multi media couplers select unicast and broadcast forwarding separately
//! ([`CouplerAccess::set_rf_coupler_frames`], AN186 §2.3.3.3). A coupler without
//! this control can forward Ready frames.
//!
//! [`RfWay`] tracks the route format for coupler commands, the discovery format for
//! address checks and serial-number writes, and any override for a particular
//! connection. An RF Multi interface starts in Fast mode. If both tool-side and
//! target-side couplers need configuration, update the tool side first to match the
//! local interface.
//!
//! Address checks start with Ready frames on the target RF segment. Discovery can
//! alternate Ready and Fast between attempts. Prefer the format of a successful
//! response when it identifies the target's receive format. After converting the
//! device to RF Multi, switch to Fast. Before each transport connection, match the
//! target's receive format and the tool's transmit format on their respective sides
//! of the route.

use zweidraehte_ets_files::schema::{RfCapabilities, RfReception, RfTransmission};
use zweidraehte_project::{DomainAddress, Medium};
use zweidraehte_proto::address::IndividualAddress;

use super::{AccessErrorKind, AccessResult, CouplerAccess, InterfaceControl};
use crate::path::PathCoupler;
use crate::provider::Device;

/// RF frame format.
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

    /// Initial discovery format. Use Fast for an RF Multi receiver and Ready
    /// otherwise. Devices in discovery use fast or Ready reception.
    fn searched_in(rf: &RfCapabilities) -> Self {
        match rf.receives {
            Some(receives) if receives != RfReception::Ready => Self::Fast,
            _ => Self::Ready,
        }
    }
}

/// RF media coupler on the route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RfCoupler {
    address: IndividualAddress,
    /// Whether the coupler supports RF Multi frame selection.
    multi: bool,
}

impl RfCoupler {
    fn of(coupler: &PathCoupler) -> Self {
        Self { address: coupler.address, multi: coupler.features.rf_multi }
    }
}

/// RF capabilities and location of the tool's interface.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Tool {
    /// The interface is on RF.
    pub on_rf: bool,
    /// RF domain address reported by the interface, if available.
    pub domain: Option<DomainAddress>,
    /// It is an RF Multi interface
    /// ([`InterfaceControl::rf_multi_interface`]).
    pub multi: bool,
    /// Whether the tool sends discovery system broadcasts directly on its local
    /// medium.
    pub local_system_broadcast: bool,
}

impl Tool {
    /// Resolve the tool's RF location from `local` when supplied, or infer it from
    /// the couplers using [`Self::along`].
    pub(crate) fn of(local: Option<crate::path::Domain>, couplers: &[PathCoupler]) -> Self {
        match local {
            Some(local) => Self { on_rf: local.medium == Medium::Rf, domain: local.address, ..Self::default() },
            None => Self::along(couplers),
        }
    }

    /// Infer the tool's medium from the first coupler. An upward crossing from RF
    /// puts the tool on RF. Without a domain address the target cannot be assumed
    /// directly reachable by radio.
    pub(crate) fn along(couplers: &[PathCoupler]) -> Self {
        let on_rf = couplers.first().is_some_and(|first| !first.downwards && first.secondary == Medium::Rf);
        Self { on_rf, ..Self::default() }
    }
}

/// Last RF Multi frame format selected for each operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Levels {
    /// Default format for coupler commands, path setup and teardown, and connections
    /// without an override.
    way: RfFrames,
    /// Format for address checks, discovery, and writes by serial number.
    finding: RfFrames,
}

/// Route to one target and the RF formats selected during the task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RfWay {
    tool: Tool,
    /// The device is on RF.
    device_on_rf: bool,
    /// Tool and device share an RF domain. The tool can transmit directly without
    /// configuring the intervening project couplers.
    by_radio: bool,
    /// The tool's domain is not the device's.
    other_domain: bool,
    rf: RfCapabilities,
    /// The device is secure-capable: it is searched for by its serial
    /// number even off RF.
    secure: bool,
    /// First coupler in tool-to-device order.
    first: Option<(RfCoupler, Medium, Medium)>,
    /// First coupler forwarding traffic onto RF.
    first_rf: Option<RfCoupler>,
    /// First TP1-to-RF coupler.
    first_tp1_rf: Option<RfCoupler>,
    /// Coupler serving the target's RF segment. For a wired target reached from RF,
    /// use the last coupler on the path that forwards onto RF.
    media: Option<RfCoupler>,
    /// Frame selections for an RF Multi interface. Absent for other interfaces.
    levels: Option<Levels>,
    /// Frame format for the current discovery attempt.
    asked: RfFrames,
    /// Inferred response format when the couplers were explicitly set to the
    /// discovery format for each attempt.
    answered: Option<RfFrames>,
    /// Format of a successful direct radio discovery. A device answers in the format
    /// of the request, revealing the format it accepts in its initial state (AN186
    /// §2.2.3.2, table 4).
    found_in: Option<RfFrames>,
    /// Whether this task has already switched the target to RF Multi mode.
    made_multi: bool,
}

impl RfWay {
    /// Construct the RF route to `device` from the tool's interface and the couplers
    /// in tool-to-device order.
    pub(crate) fn new(couplers: &[PathCoupler], device: &Device, tool: Tool) -> Self {
        let domain = device.topology.domain_address;
        let device_on_rf = matches!(domain, Some(DomainAddress::Rf(_)));
        let by_radio = device_on_rf && tool.on_rf && tool.domain == domain;

        // A tool that reaches the device by radio passes no coupler.
        let couplers = if by_radio { &[][..] } else { couplers };
        let media = match device_on_rf {
            true => couplers.last().filter(|last| last.downwards && last.secondary == Medium::Rf),
            false => couplers.iter().rev().find(|coupler| coupler.secondary == Medium::Rf).filter(|_| tool.on_rf),
        };

        Self {
            tool: Tool { multi: tool.multi && tool.on_rf, ..tool },
            device_on_rf,
            by_radio,
            other_domain: tool.domain != domain,
            rf: device.rf,
            secure: device.applications.first().is_some_and(|first| first.options.is_secure_enabled().value),
            first: couplers.first().map(|first| (RfCoupler::of(first), first.primary, first.secondary)),
            first_rf: couplers.iter().find(|coupler| coupler.secondary == Medium::Rf).map(RfCoupler::of),
            first_tp1_rf: couplers
                .iter()
                .find(|coupler| coupler.primary == Medium::Tp1 && coupler.secondary == Medium::Rf)
                .map(RfCoupler::of),
            media: media.map(RfCoupler::of),
            levels: (tool.multi && tool.on_rf).then_some(Levels { way: RfFrames::Fast, finding: RfFrames::Fast }),
            asked: RfFrames::searched_in(&device.rf),
            answered: None,
            found_in: None,
            made_multi: false,
        }
    }

    /// Whether the tool reaches the device by radio in its own RF domain.
    pub(crate) fn by_radio(&self) -> bool {
        self.by_radio
    }

    /// Receive format declared by the target's RF hardware, if known.
    fn heard(&self) -> Option<RfFrames> {
        self.device_on_rf.then(|| RfFrames::heard_by(&self.rf)).flatten()
    }

    /// Return the tool-side RF coupler when it is distinct from the target-side
    /// coupler.
    fn own(&self) -> Option<RfCoupler> {
        let (first, _, secondary) = self.first?;
        (secondary == Medium::Rf && Some(first) != self.media).then_some(first)
    }

    // ============================================================================
    // Telling
    // ============================================================================

    /// Send a frame-selection command to `coupler` using the route's current format.
    async fn tell<D: InterfaceControl + CouplerAccess>(
        &self,
        device: &mut D,
        coupler: RfCoupler,
        unicast: Option<RfFrames>,
        broadcast: Option<RfFrames>,
    ) -> AccessResult<()> {
        self.say_way(device).await?;
        tell(device, coupler.address, unicast, broadcast).await
    }

    /// Select the route format on the RF Multi interface before opening or closing
    /// the path or waiting for the device to restart.
    pub(crate) async fn say_way<D: InterfaceControl + CouplerAccess>(&self, device: &mut D) -> AccessResult<()> {
        match self.levels {
            Some(levels) => device.set_interface_frames(levels.way).await,
            None => Ok(()),
        }
    }

    /// Select the discovery format on the RF Multi interface before an address
    /// check, scan round, or serial-number write.
    pub(crate) async fn say_finding<D: InterfaceControl + CouplerAccess>(&self, device: &mut D) -> AccessResult<()> {
        match self.levels {
            Some(levels) => device.set_interface_frames(levels.finding).await,
            None => Ok(()),
        }
    }

    /// Set the frame format used to reach the target.
    ///
    /// If the interface sends directly, update its discovery format. Otherwise
    /// configure the target-side coupler when it supports RF Multi or the requested
    /// format requires it. Configure a separate tool-side RF Multi coupler first so
    /// it matches the interface.
    async fn switch<D: InterfaceControl + CouplerAccess>(
        &mut self,
        device: &mut D,
        frames: RfFrames,
    ) -> AccessResult<()> {
        let behind_multi = self.other_domain && self.first_rf.is_some_and(|first| first.multi);
        if let Some(levels) = &mut self.levels
            && (self.tool.local_system_broadcast || behind_multi)
        {
            levels.way = frames;

            return Ok(());
        }

        self.couplers(device, frames).await
    }

    /// Configure both forwarding directions on the target-side coupler for `frames`,
    /// if required. First match any tool-side RF Multi coupler to the local
    /// interface.
    async fn couplers<D: InterfaceControl + CouplerAccess>(
        &self,
        device: &mut D,
        frames: RfFrames,
    ) -> AccessResult<()> {
        let Some(media) = self.media else { return Ok(()) };

        if let Some(own) = self.own().filter(|own| own.multi) {
            let sent = if self.levels.is_some() { RfFrames::Fast } else { RfFrames::Ready };

            self.tell(device, own, Some(sent), Some(sent)).await?;
        }

        if media.multi || frames != RfFrames::Ready {
            self.tell(device, media, Some(frames), Some(frames)).await?;
        }

        Ok(())
    }

    // ============================================================================
    // Finding the device
    // ============================================================================

    /// Select Ready frames on the target's RF Multi coupler for the initial unicast
    /// address check. Use Ready on a directly connected RF Multi interface in the
    /// target's domain as well.
    pub(crate) async fn before_check<D: InterfaceControl + CouplerAccess>(
        &mut self,
        device: &mut D,
    ) -> AccessResult<()> {
        if let Some(media) = self.media.filter(|media| media.multi && self.device_on_rf) {
            self.tell(device, media, Some(RfFrames::Ready), None).await?;
        }

        if let Some(levels) = &mut self.levels
            && self.by_radio
        {
            levels.finding = RfFrames::Ready;
        }

        self.say_finding(device).await
    }

    /// Prepare the interface and couplers for discovery, even if the address check
    /// was skipped.
    ///
    /// For an RF end device, select its receive format when the first coupler
    /// supports RF Multi, or when a direct RF Multi interface addresses a non-Multi
    /// program. Otherwise match the tool's interface and its media coupler. Use Fast
    /// when both support RF Multi and Ready when only one does. Continue discovery
    /// after a configuration failure.
    pub(crate) async fn before_search<D: InterfaceControl + CouplerAccess>(
        &mut self,
        device: &mut D,
    ) -> AccessResult<()> {
        let first = self.first.map(|(first, _, _)| first);

        let switched = first.map_or(self.levels.is_some() && !self.rf.multi_program, |first| first.multi);
        if let Some(heard) = self.heard()
            && !self.rf.coupler
            && switched
        {
            let _ = self.switch(device, heard).await;

            return Ok(());
        }

        let Some((first, _, Medium::Rf)) = self.first.filter(|_| self.tool.on_rf) else { return Ok(()) };

        match (&mut self.levels, first.multi) {
            (Some(levels), true) => {
                levels.way = RfFrames::Fast;
                self.tell(device, first, Some(RfFrames::Fast), Some(RfFrames::Fast)).await
            }
            (Some(levels), false) => {
                levels.way = RfFrames::Ready;
                Ok(())
            }
            (None, true) => self.tell(device, first, Some(RfFrames::Ready), Some(RfFrames::Ready)).await,
            (None, false) => Ok(()),
        }
    }

    /// Whether each serial-number discovery attempt needs a coupler update. This
    /// applies to RF or secure-capable end devices with a known receive format when
    /// the interface does not send the search directly.
    fn tells_each_round(&self) -> bool {
        (self.device_on_rf || self.secure)
            && (self.rf.receives.is_some() || self.rf.sends.is_some())
            && !self.rf.coupler
            && !(self.tool.local_system_broadcast && self.levels.is_some())
    }

    /// Configure the route for the current discovery attempt. Start with Fast for
    /// devices that support reception beyond Ready. After an unanswered attempt,
    /// [`Self::unanswered`] alternates the format.
    ///
    /// For a direct radio search, set the interface format. For a search that
    /// requires per-round coupler configuration, set the target-side coupler
    /// instead. An RF Multi interface in another domain behind a TP1-to-RF Multi
    /// coupler otherwise sends Fast.
    pub(crate) async fn before_round<D: InterfaceControl + CouplerAccess>(
        &mut self,
        device: &mut D,
    ) -> AccessResult<()> {
        let behind_multi = self.other_domain && self.first_tp1_rf.is_some_and(|coupler| coupler.multi);

        if let Some(levels) = &mut self.levels
            && !self.other_domain
        {
            levels.finding = self.asked;
        } else if self.tells_each_round() {
            self.couplers(device, self.asked).await?;
        } else if let Some(levels) = &mut self.levels
            && behind_multi
        {
            levels.finding = RfFrames::Fast;
            levels.way = RfFrames::Fast;
        }

        self.say_finding(device).await
    }

    /// Alternate the discovery format after an unanswered scan.
    pub(crate) fn unanswered(&mut self) {
        self.asked = match self.asked {
            RfFrames::Ready => RfFrames::Fast,
            _ => RfFrames::Ready,
        };
    }

    /// Record a successful discovery and the response format when the scan format
    /// identifies it.
    // TODO: an RF Multi interface in the device's domain hears in which
    // kind the device answered; the search does not say it.
    pub(crate) fn answered(&mut self) {
        self.answered = self.tells_each_round().then_some(self.asked);
        self.found_in = (self.by_radio && self.levels.is_some()).then_some(self.asked);
    }

    /// After discovery, use the observed response format if known, otherwise the
    /// hardware's receive format. Keep the existing configuration if neither is
    /// known.
    pub(crate) async fn found<D: InterfaceControl + CouplerAccess>(&mut self, device: &mut D) -> AccessResult<()> {
        let frames = match (self.answered, self.rf.receives) {
            (Some(answered), _) => answered,
            (None, Some(RfReception::Ready)) => RfFrames::Ready,
            (None, Some(_)) => RfFrames::Fast,
            (None, None) => return self.say_finding(device).await,
        };

        self.switch(device, frames).await?;
        self.say_finding(device).await
    }

    /// Whether the device answered the search in RF Multi frames: it is an
    /// RF Multi device already and is not made one.
    pub(crate) fn answered_in_multi(&self) -> bool {
        self.answered.is_some_and(|answered| answered != RfFrames::Ready)
    }

    /// Switch to fast frames once this task has configured the target for RF Multi,
    /// including for its address session.
    pub(crate) async fn made_multi<D: InterfaceControl + CouplerAccess>(&mut self, device: &mut D) -> AccessResult<()> {
        self.made_multi = true;
        self.switch(device, RfFrames::Fast).await
    }

    /// Prepare for connected management after address programming, or before an
    /// unload. When a tool-side RF Multi interface and coupler reach a wired target,
    /// switch them to Fast. Keep the discovery settings for an RF Multi program.
    /// Configuration is best effort.
    pub(crate) async fn before_device_work<D: InterfaceControl + CouplerAccess>(&mut self, device: &mut D) {
        if self.rf.multi_program || self.by_radio || self.levels.is_none() {
            return;
        }

        if self.first.is_some_and(|(first, _, _)| first.multi) {
            let _ = self.couplers(device, RfFrames::Fast).await;
        }
    }

    // ============================================================================
    // Connections
    // ============================================================================

    /// Configure the route for a management connection. Return an explicit interface
    /// frame format when the connection needs to override the route default.
    ///
    /// For the connectionless address session, use the successful direct-discovery
    /// format, defaulting to Fast. A device discovered in Ready mode may still
    /// require Ready frames for the write that switches it to RF Multi (AN186
    /// §2.4.2). It can reply as an RF Multi device and continue receiving Ready
    /// frames in programming mode (§2.3.1.1 and §2.3.2.6.3). Connected address
    /// sessions use Fast after conversion to RF Multi and never open in Slow mode.
    ///
    /// On the first task connection, select formats for the tool interface and the
    /// target's route. A wired target behind an RF interface and coupler uses Fast
    /// when both support RF Multi and Ready when only one does. A directly reached
    /// RF target uses Ready for a non-Multi program and its declared format for a
    /// Multi program, defaulting to Fast.
    ///
    /// For a routed RF target, configure the tool-side coupler for the interface's
    /// unicast format before configuring the target-side coupler for the receiver.
    pub(crate) async fn before_connection<D: InterfaceControl + CouplerAccess>(
        &mut self,
        device: &mut D,
        session: bool,
        connectionless: bool,
        first_of_task: bool,
        for_task: bool,
    ) -> AccessResult<Option<RfFrames>> {
        let heard = self.heard();

        if session {
            if connectionless {
                return Ok(Some(self.found_in.unwrap_or(RfFrames::Fast)));
            }

            let own_multi = self.tool.on_rf
                && self.first.is_some_and(|(first, _, secondary)| secondary == Medium::Rf && first.multi);
            if self.made_multi || (self.levels.is_some() && own_multi) {
                return Ok(Some(RfFrames::Fast));
            }

            return Ok(heard.map(|heard| if heard == RfFrames::Ready { heard } else { RfFrames::Fast }));
        }

        let mut frames = None;

        if first_of_task {
            match (self.device_on_rf, self.first.is_some(), self.media) {
                (false, _, _) => {
                    if let Some((first, _, _)) = self.first.filter(|_| self.tool.on_rf) {
                        match (self.levels.is_some(), first.multi) {
                            (true, true) => {
                                frames = Some(RfFrames::Fast);
                                self.tell(device, first, Some(RfFrames::Fast), Some(RfFrames::Fast)).await?;
                            }
                            (true, false) => frames = Some(RfFrames::Ready),
                            (false, true) => {
                                self.tell(device, first, Some(RfFrames::Ready), Some(RfFrames::Ready)).await?
                            }
                            (false, false) => {}
                        }
                    }
                }
                (true, true, Some(media)) if for_task => {
                    let frames = heard.unwrap_or(RfFrames::Ready);

                    if media.multi || frames != RfFrames::Ready {
                        self.tell(device, media, Some(frames), None).await?;
                    }
                }
                (true, false, _) => {
                    frames = Some(match self.rf.multi_program {
                        true => heard.unwrap_or(RfFrames::Fast),
                        false => RfFrames::Ready,
                    });
                }
                (true, true, _) => {}
            }
        }

        if let Some(media) = self.media.filter(|_| self.device_on_rf) {
            if let Some(own) = self.own() {
                let sent = match (own.multi, self.levels.is_some()) {
                    (false, _) => RfFrames::Ready,
                    (true, multi) => {
                        let sent = if multi { RfFrames::Fast } else { RfFrames::Ready };

                        self.tell(device, own, Some(sent), None).await?;

                        sent
                    }
                };

                frames = Some(sent);
            }

            self.tell(device, media, heard, None).await?;
        }

        Ok(frames)
    }

    /// Retry the first unanswered direct RF transport connection in Ready mode when
    /// the program supports RF Multi. The physical device may still be in its
    /// factory RF Ready mode.
    pub(crate) fn retried_in_ready(&self, first_of_task: bool) -> bool {
        first_of_task && self.device_on_rf && self.first.is_none() && self.rf.multi_program
    }

    /// Select the connection's frame format on the RF Multi interface, using the
    /// route default if there is no override.
    pub(crate) async fn say_connection<D: InterfaceControl + CouplerAccess>(
        &self,
        device: &mut D,
        frames: Option<RfFrames>,
    ) -> AccessResult<()> {
        match (self.levels, frames) {
            (Some(_), Some(frames)) => device.set_interface_frames(frames).await,
            (Some(_), None) => self.say_way(device).await,
            (None, _) => Ok(()),
        }
    }

    /// Make a best-effort attempt to wake a slow receiver using `frames`. Set the
    /// target coupler's unicast format or, for a direct radio path, the interface
    /// format.
    pub(crate) async fn try_wake_in<D: InterfaceControl + CouplerAccess>(&self, device: &mut D, frames: RfFrames) {
        match self.media.filter(|_| self.device_on_rf) {
            Some(media) => {
                let _ = self.tell(device, media, Some(frames), None).await;
            }
            None if self.levels.is_some() => {
                let _ = device.set_interface_frames(frames).await;
            }
            None => {}
        }
    }

    /// Whether a media coupler or a direct RF Multi interface can select the format
    /// of the wake request.
    pub(crate) fn wakes_through_the_way(&self) -> bool {
        self.media.is_some_and(|_| self.device_on_rf) || self.levels.is_some()
    }
}

/// Configure the RF format at `address`. Accept an unsupported control only when the
/// requested format is RF Ready, which the coupler already uses.
async fn tell<D: InterfaceControl + CouplerAccess>(
    device: &mut D,
    address: IndividualAddress,
    unicast: Option<RfFrames>,
    broadcast: Option<RfFrames>,
) -> AccessResult<()> {
    let ready_only = [unicast, broadcast].into_iter().flatten().all(|frames| frames == RfFrames::Ready);

    match device.set_rf_coupler_frames(address, unicast, broadcast).await {
        Err(error) if error.kind == AccessErrorKind::ResourceUnavailable && ready_only => Ok(()),
        told => told,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verify receive-capability precedence, the initial discovery format, and the
    /// transmit-capability fallback.
    #[test]
    fn the_frames_of_a_device_follow_its_hardware() {
        let rf = |receives, sends| RfCapabilities { receives, sends, multi_program: false, coupler: false };
        let sends = Some(RfTransmission::ReadyFastSlow);

        for (capabilities, heard, searched) in [
            (rf(Some(RfReception::Ready), sends), Some(RfFrames::Ready), RfFrames::Ready),
            (rf(Some(RfReception::ReadyFast), sends), Some(RfFrames::Fast), RfFrames::Fast),
            (rf(Some(RfReception::Slow), sends), Some(RfFrames::Slow), RfFrames::Fast),
            (rf(None, Some(RfTransmission::Ready)), Some(RfFrames::Ready), RfFrames::Ready),
            (rf(None, sends), Some(RfFrames::Fast), RfFrames::Ready),
            (rf(None, None), None, RfFrames::Ready),
        ] {
            assert_eq!(RfFrames::heard_by(&capabilities), heard, "{capabilities:?}");
            assert_eq!(RfFrames::searched_in(&capabilities), searched, "{capabilities:?}");
        }
    }
}
