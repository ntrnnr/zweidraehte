//! Get past the restart of a device that the queue has just programmed.
//!
//! A task ends as soon as it has restarted its device. Interfaces, routers and
//! couplers carry the connection to the devices behind them, so the next
//! device cannot be reached until they are back, and the connection of the
//! tool may be gone for good:
//!
//! ```text
//! task ends, device restarts
//!   |-- answers again ------------------------------> next device
//!   `-- stays silent, or the connection is lost
//!         `-- connect again, for up to a minute
//!               |-- answers again ------------------> next device
//!               `-- stays silent: warning ----------> next device
//! ```

use std::future::Future;
use std::time::Duration;

use tokio::time::{Instant, sleep};
use zweidraehte_client::{BusResult, KnxBus};
use zweidraehte_download::DownloadOptions;
use zweidraehte_project::ProjectDeviceId;
use zweidraehte_proto::address::IndividualAddress;

use crate::error::{Error, Result};
use crate::programming::ProgrammingObserver;
use crate::{PlannedProjectDevice, ProjectTask};

/// How long a restarted device is left alone. One that has not gone down yet
/// would still answer.
const QUIET: Duration = Duration::from_millis(1200);
/// The pause between two attempts to reach the device or the interface.
const PAUSE: Duration = Duration::from_millis(500);
/// How long an interface has to take a connection again.
const RECONNECT_WITHIN: Duration = Duration::from_secs(60);
/// How long the device alone is asked for, and one with an IP side, which takes
/// longer to start.
const ANSWER_WITHIN: Duration = Duration::from_secs(20);
const IP_ANSWER_WITHIN: Duration = Duration::from_secs(70);
/// How long one answer may take.
const ANSWER_WINDOW: Duration = Duration::from_secs(1);

/// A device whose task has ended with a restart.
#[derive(Debug, Clone)]
pub(crate) struct RestartedDevice {
    pub id: ProjectDeviceId,
    address: IndividualAddress,
    has_ip_side: bool,
    since: Instant,
}

impl RestartedDevice {
    /// `planned`, if the task that it just completed restarts a device and
    /// leaves it at the address of the project.
    // TODO: a device that was returned to its unloaded address is not waited
    // for. If it carried the connection, the next device fails.
    pub(crate) fn after(planned: &PlannedProjectDevice) -> Option<Self> {
        let is_restarted = match planned.task {
            ProjectTask::Update | ProjectTask::Load(_) | ProjectTask::Reset => true,
            ProjectTask::Unload(options) => !options.intersects(DownloadOptions::NETWORK_CONFIGURATION),
            ProjectTask::ProgrammingMode(_)
            | ProjectTask::Compare
            | ProjectTask::CompareAll
            | ProjectTask::Info
            | ProjectTask::Read => false,
        };

        is_restarted.then(|| Self {
            id: planned.id.clone(),
            address: planned.device.individual_address(),
            has_ip_side: planned.device.product().hardware_ip_enabled().unwrap_or(false),
            since: Instant::now(),
        })
    }

    pub(crate) fn address(&self) -> IndividualAddress {
        self.address
    }

    /// Until when a connection that does not come about may be the fault of
    /// this restart.
    pub(crate) fn may_interrupt_until(&self) -> Instant {
        self.since + RECONNECT_WITHIN
    }

    /// The same for a device that is missing by now.
    pub(crate) fn may_return_until(&self) -> Instant {
        Instant::now() + RECONNECT_WITHIN
    }

    /// Wait until the device answers over `bus`. Returns whether it did: it may
    /// not be back in time, and `bus` may have ended with the restart. The two
    /// cannot be told apart over every connection.
    pub(crate) async fn is_back(&self, bus: &KnxBus, observer: &mut impl ProgrammingObserver) -> bool {
        // A connection to the device itself opens again by itself, and answers
        // for the device before it has.
        if bus.local_interface().is_some_and(|local| local.direct.is_some()) {
            return true;
        }

        observer.awaiting_restart(&self.id);

        let within = if self.has_ip_side { IP_ANSWER_WITHIN } else { ANSWER_WITHIN };
        let deadline = Instant::now() + within;

        sleep(QUIET.saturating_sub(self.since.elapsed())).await;

        // The queue looks for a cancellation itself before the next device.
        while !observer.cancelled() {
            match bus.network_management().is_device_present(self.address, ANSWER_WINDOW).await {
                Ok(true) => return true,
                Ok(false) if Instant::now() < deadline => sleep(PAUSE).await,
                Ok(false) => return false,
                Err(error) => {
                    log::info!("the connection ended with the restart of {}: {error}", self.address);

                    return false;
                }
            }
        }

        true
    }
}

/// Open a connection. After the restart of a device the interface may not be
/// back yet, so what fails before `retry_until` is tried again, unless the
/// queue `is_cancelled` by then.
pub(crate) async fn connect_after<Connecting>(
    retry_until: Option<Instant>,
    is_cancelled: impl Fn() -> bool,
    mut connect: impl FnMut() -> Result<Connecting>,
) -> Result<KnxBus>
where
    Connecting: Future<Output = BusResult<KnxBus>>,
{
    loop {
        match connect()?.await {
            Ok(bus) => return Ok(bus),
            Err(error) if retry_until.is_some_and(|until| Instant::now() + PAUSE < until) => {
                if is_cancelled() {
                    return Err(Error::Cancelled);
                }

                log::debug!("the interface is not back yet: {error}");
                sleep(PAUSE).await;
            }
            Err(error) => return Err(error.into()),
        }
    }
}
