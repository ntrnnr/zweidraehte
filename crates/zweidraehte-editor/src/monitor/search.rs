//! Looking for devices over the connection that is listened to.

use std::ops::RangeInclusive;
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use zweidraehte_client::{AddressTarget, BroadcastForm, BusError, IndividualAddress, KnxBus};
use zweidraehte_download::access::{AccessError, AccessErrorKind, AccessResult};
use zweidraehte_inspect::{BusSearch, Findings, Presence, ScanEnd};

use super::inspection::Shared;

/// How long a device has to answer. One behind couplers takes longer than one on
/// the same line.
const ANSWER_WINDOW: Duration = Duration::from_secs(1);

/// A tenth of the time between two questions for the programming mode. The bus is
/// left alone in between, and the search can be ended.
const PAUSE: Duration = Duration::from_millis(200);

/// What [`Capture::search`](super::Capture::search) looks for.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SearchRequest {
    /// Which addresses are in use. Goes on where an earlier scan ended.
    Addresses(RangeInclusive<IndividualAddress>),
    /// Which devices are in programming mode, until
    /// [`Capture::stop_inspection`](super::Capture::stop_inspection). The
    /// findings grow with each device that answers.
    ProgrammingMode,
    SerialNumber([u8; 6]),
}

/// A search over a connection to an interface.
pub(super) struct SearchedBus<'a>(pub &'a KnxBus);

impl BusSearch for SearchedBus<'_> {
    async fn probe(&mut self, address: IndividualAddress) -> AccessResult<Option<Presence>> {
        // A connection to ourselves would only show that the interface is there.
        if address == self.0.assigned_address() {
            return Ok(Some(Presence::Ours));
        }
        let found = self.0.network_management().probe_device(address, ANSWER_WINDOW).await.map_err(failed)?;

        Ok(found.map(|device| Presence::Device { mask_version: device.mask_version }))
    }

    async fn ask_programming_mode(&mut self, on_answer: &mut dyn FnMut(IndividualAddress)) -> AccessResult<()> {
        match self.0.network_management().watch_programming_mode(ANSWER_WINDOW, on_answer).await {
            // Nobody acknowledged the broadcast, so nobody is there.
            Err(BusError::NegativeConfirmation) => Ok(()),
            other => other.map_err(failed),
        }
    }

    async fn serials_in_programming_mode(&mut self) -> AccessResult<Vec<(IndividualAddress, [u8; 6])>> {
        let management = self.0.network_management();
        let devices = management.read_programming_mode_devices(ANSWER_WINDOW, BroadcastForm::Ordinary).await;

        Ok(none_found(devices)?.into_iter().map(|device| (device.address, device.serial_number)).collect())
    }

    async fn pause(&mut self) {
        tokio::time::sleep(PAUSE).await;
    }

    async fn with_serial(&mut self, serial: [u8; 6]) -> AccessResult<Vec<IndividualAddress>> {
        let management = self.0.network_management();

        none_found(management.read_individual_addresses(AddressTarget::Serial(serial), ANSWER_WINDOW).await)
    }
}

/// A broadcast that nobody acknowledged has found nobody.
fn none_found<T>(found: Result<Vec<T>, BusError>) -> AccessResult<Vec<T>> {
    match found {
        Err(BusError::NegativeConfirmation) => Ok(Vec::new()),
        other => other.map_err(failed),
    }
}

fn failed(error: BusError) -> AccessError {
    AccessError::new(AccessErrorKind::Failed, error.to_string())
}

/// Do `request`, and add what it finds to what is known.
pub(super) async fn search(
    bus: &mut impl BusSearch,
    request: SearchRequest,
    shared: &Shared,
    progress: &mpsc::UnboundedSender<()>,
) {
    let mut findings = shared.get().findings.unwrap_or_default();
    let mut shown = Instant::now();
    let follow = |findings: &Findings| {
        shared.follow(&mut shown, progress, |inspection| inspection.findings = Some(findings.clone()))
    };

    let end = match request {
        SearchRequest::Addresses(range) => Ok(findings.scan(bus, range, follow).await),
        SearchRequest::ProgrammingMode => {
            // Each device at once: whoever just pressed a button waits for it.
            let mut last = None;
            let follow = |findings: &Findings| {
                shared.follow_changes(&mut last, &findings.in_programming_mode, progress, |inspection| {
                    inspection.findings = Some(findings.clone());
                })
            };

            Ok(findings.watch_programming_mode(bus, follow).await)
        }
        SearchRequest::SerialNumber(serial) => bus.with_serial(serial).await.map(|found| {
            findings.with_serial = Some((serial, found));

            ScanEnd::Complete
        }),
    };

    shared.finish(end, |inspection| inspection.findings = Some(findings));
}
