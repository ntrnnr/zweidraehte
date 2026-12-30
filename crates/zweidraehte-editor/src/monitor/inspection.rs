//! Looking into a device over the connection that is listened to.

use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use zweidraehte_client::{BusDeviceManagement, IndividualAddress, KnxBus};
use zweidraehte_download::access::{AccessError, AccessErrorKind, AccessResult, Credential, DeviceManagement};
use zweidraehte_inspect::{AccessKey, AnalogReading, Findings, Inspector, MemoryService, Reading, ScanEnd, Snapshot};
use zweidraehte_proto::messages::apdu::restart::EraseCode;

use super::sequences::ProjectSequences;
use super::{Masks, lock};

/// How often a scan shows how far it is. All that was read is copied for that.
const SHOW_INTERVAL: Duration = Duration::from_millis(200);

/// What [`Capture::inspect`](super::Capture::inspect) asks of a device.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum InspectionRequest {
    /// Read what tells which device it is and how it is doing, without a scan.
    Overview,
    /// Switch the programming mode, and read it again.
    SetProgrammingMode(bool),
    /// The device does not answer to this.
    Restart,
    /// Let the device erase something and restart. The time it takes is in
    /// [`Inspection::restart_time`].
    MasterReset {
        erase_code: EraseCode,
        /// 0 for all of the device.
        channel: u8,
    },
    /// Read the group tables, where the mask of the device says they are.
    ReadTables(Masks),
    /// List the objects and properties, without their values. Goes on where an earlier
    /// scan ended.
    Scan,
    /// Look for a property by its number, which a scan need not have found.
    FindProperty {
        object: u16,
        property: u16,
    },
    /// Read the values of several properties, each by the index of its object
    /// and its number.
    ReadProperties(Vec<(u16, u16)>),
    /// The property is read again afterwards.
    WriteProperty {
        object: u16,
        property: u16,
        start: u16,
        count: u16,
        data: Vec<u8>,
    },
    /// The answer is in [`Inspection::answer`].
    CallFunction {
        object: u16,
        property: u16,
        data: Vec<u8>,
        /// Read the state instead of giving a command.
        is_read: bool,
    },
    ReadMemory {
        service: MemoryService,
        address: u32,
        length: usize,
    },
    /// The octets are read back afterwards.
    WriteMemory {
        service: MemoryService,
        address: u32,
        data: Vec<u8>,
    },
    /// Read a channel of the A/D converter several times. The result is in
    /// [`Inspection::analog`].
    ReadAnalog {
        channel: u8,
        count: u8,
    },
    /// Have the device ask for `key` for access at `level`, or for none with
    /// [`AccessKey::UNSET`]. The project takes no note of it.
    SetAccessKey {
        level: u8,
        key: AccessKey,
    },
    /// Bring the stored sequence numbers to those of the device, by what a
    /// secured connection starts with (S-A_Sync, 03/03/07 §5.3.2). The result is
    /// in [`Inspection::sequences`]. Stored numbers are only ever raised, as
    /// other devices may know the higher ones.
    Synchronize {
        /// Take the device at a lower number than it had before, until the
        /// connection to the interface ends. This is for a user who was asked
        /// because of [`Inspection::behind`]: recorded telegrams of the device
        /// from that number on are taken once more.
        accepted: Option<SequenceBehind>,
    },
}

impl InspectionRequest {
    /// Whether the device can hold something else afterwards. What a function
    /// does is not known, so it counts as well.
    pub fn changes_device(&self) -> bool {
        match self {
            Self::WriteProperty { .. } | Self::WriteMemory { .. } | Self::SetAccessKey { .. } => true,
            Self::CallFunction { is_read, .. } => !is_read,
            Self::MasterReset { erase_code, .. } => *erase_code != EraseCode::Confirmed,
            Self::Overview
            | Self::SetProgrammingMode(_)
            | Self::Restart
            | Self::ReadTables(_)
            | Self::Scan
            | Self::FindProperty { .. }
            | Self::ReadProperties(_)
            | Self::ReadMemory { .. }
            | Self::ReadAnalog { .. }
            | Self::Synchronize { .. } => false,
        }
    }
}

/// A device that goes on with a number below one that it has already used. All
/// it says counts as a replay until that is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SequenceBehind {
    pub serial: [u8; 6],
    pub reported: u64,
}

/// The stored sequence numbers before a synchronisation and after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SynchronizedSequences {
    /// The next one for what we send.
    pub ours: (u64, u64),
    /// The next one that is taken from the device. `None` if the project does
    /// not know its serial number.
    pub device: Option<(u64, u64)>,
}

/// The device to look into, and how to get into it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedDevice {
    pub address: IndividualAddress,
    /// A secured connection takes sequence numbers from the project, see
    /// [`Capture::set_project`](super::Capture::set_project).
    pub credential: Credential,
    /// What to ask for an access level with, if the device has any.
    pub access_key: Option<AccessKey>,
}

/// What became of the last request to a device or [search](super::Capture::search),
/// and all that is known from it.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Inspection {
    pub state: InspectionState,
    /// `None` until the device was connected to for the first time.
    pub snapshot: Option<Snapshot>,
    /// The devices that searches found. `None` for a request to a device.
    pub findings: Option<Findings>,
    /// What a function property returned, with the return code in front.
    pub answer: Option<Vec<u8>>,
    /// How long the device takes to restart, as it says itself.
    pub restart_time: Option<Duration>,
    /// The result of [`InspectionRequest::ReadAnalog`]. It is no part of the
    /// snapshot, as it is only true for a moment.
    pub analog: Option<AnalogReading>,
    /// The result of [`InspectionRequest::Synchronize`].
    pub sequences: Option<SynchronizedSequences>,
    /// The request failed because of this. The user can accept it with
    /// [`InspectionRequest::Synchronize`].
    pub behind: Option<SequenceBehind>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum InspectionState {
    #[default]
    Idle,
    UnderWay,
    Done,
    /// By [`Capture::stop_inspection`](super::Capture::stop_inspection). What was
    /// read until then is there.
    Stopped,
    /// With the reason. What was read until then is there.
    Failed(String),
}

/// The part of an [`Inspection`] that the thread and its owner share.
#[derive(Clone, Default)]
pub(super) struct Shared {
    inspection: Arc<Mutex<Inspection>>,
    is_stopping: Arc<AtomicBool>,
}

/// A request on its way to the thread.
pub(super) struct Job {
    pub device: InspectedDevice,
    pub request: InspectionRequest,
}

impl Shared {
    pub(super) fn get(&self) -> Inspection {
        lock(&self.inspection).clone()
    }

    pub(super) fn is_under_way(&self) -> bool {
        lock(&self.inspection).state == InspectionState::UnderWay
    }

    pub(super) fn begin(&self, known: Option<Snapshot>) {
        self.is_stopping.store(false, Ordering::Relaxed);
        *lock(&self.inspection) =
            Inspection { state: InspectionState::UnderWay, snapshot: known, ..Inspection::default() };
    }

    pub(super) fn begin_search(&self, known: Findings) {
        self.begin(None);
        lock(&self.inspection).findings = Some(known);
    }

    pub(super) fn stop(&self) {
        self.is_stopping.store(true, Ordering::Relaxed);
    }

    /// The connection is gone, and with it whoever would have ended this.
    pub(super) fn abandon(&self, reason: &str) {
        let mut inspection = lock(&self.inspection);

        if inspection.state == InspectionState::UnderWay {
            inspection.state = InspectionState::Failed(reason.to_owned());
        }
    }

    /// Whether to go on, asked after each step. Lets `show` put in what there is
    /// now and then.
    pub(super) fn follow(
        &self,
        shown: &mut Instant,
        progress: &mpsc::UnboundedSender<()>,
        show: impl FnOnce(&mut Inspection),
    ) -> ControlFlow<()> {
        if self.is_stopping.load(Ordering::Relaxed) {
            return ControlFlow::Break(());
        }

        if shown.elapsed() >= SHOW_INTERVAL {
            *shown = Instant::now();
            show(&mut lock(&self.inspection));
            // The receiver outlives this.
            let _ = progress.send(());
        }

        ControlFlow::Continue(())
    }

    /// The same for what changes seldom: shows it whenever `present` is another
    /// than `last`, and then at once.
    pub(super) fn follow_changes<T: Clone + PartialEq>(
        &self,
        last: &mut Option<T>,
        present: &T,
        progress: &mpsc::UnboundedSender<()>,
        show: impl FnOnce(&mut Inspection),
    ) -> ControlFlow<()> {
        if self.is_stopping.load(Ordering::Relaxed) {
            return ControlFlow::Break(());
        }

        if last.as_ref() != Some(present) {
            *last = Some(present.clone());
            show(&mut lock(&self.inspection));
            // The receiver outlives this.
            let _ = progress.send(());
        }

        ControlFlow::Continue(())
    }

    /// Say how it ended, together with what `show` puts in.
    pub(super) fn finish(&self, outcome: AccessResult<ScanEnd>, show: impl FnOnce(&mut Inspection)) {
        let mut inspection = lock(&self.inspection);

        show(&mut inspection);
        inspection.state = match outcome {
            Ok(ScanEnd::Complete) => InspectionState::Done,
            Ok(ScanEnd::Stopped) => InspectionState::Stopped,
            Ok(ScanEnd::Lost(error)) | Err(error) => {
                if let AccessErrorKind::SequenceNumberBehind { serial, reported } = error.kind {
                    inspection.behind = Some(SequenceBehind { serial, reported });
                }

                InspectionState::Failed(error.message)
            }
            Ok(other) => InspectionState::Failed(format!("{other:?}")),
        };
    }
}

/// Do `job` over `bus`. Each has a connection of its own to the device, so that
/// none is held while the user looks at the answer, and others can get in.
pub(super) async fn inspect(
    bus: &KnxBus,
    job: Job,
    shared: Shared,
    sequences: ProjectSequences,
    progress: mpsc::UnboundedSender<()>,
) {
    if let InspectionRequest::Synchronize { accepted: Some(SequenceBehind { serial, reported }) } = job.request
        && let Err(error) = bus.accept_device_sequence(serial, reported).await
    {
        shared.abandon(&error.to_string());
        return;
    }

    let mut device = BusDeviceManagement::new(bus, job.device.address);

    perform(&mut device, job, &shared, &sequences, &progress).await;

    if let Err(error) = device.close().await {
        log::debug!("The connection to the inspected device was not closed: {error}");
    }
}

pub(super) async fn perform<D: DeviceManagement>(
    device: &mut D,
    job: Job,
    shared: &Shared,
    sequences: &ProjectSequences,
    progress: &mpsc::UnboundedSender<()>,
) {
    let outcome = fulfil(device, job, shared, sequences, progress).await;

    shared.finish(outcome, |_| {});
}

async fn fulfil<D: DeviceManagement>(
    device: &mut D,
    Job { device: InspectedDevice { credential, access_key, .. }, request }: Job,
    shared: &Shared,
    sequences: &ProjectSequences,
    progress: &mpsc::UnboundedSender<()>,
) -> AccessResult<ScanEnd> {
    let serial = match &credential {
        Credential::Secure { serial, .. } => *serial,
        Credential::Plain => None,
    };
    let stored = || {
        sequences.next(serial.as_ref()).map_err(|error| AccessError::new(AccessErrorKind::Failed, error.to_string()))
    };

    // Opening the connection is what synchronises them, so look at them first.
    // Without a project there is nothing to raise, and no need to ask.
    let mut before = (0, None);
    if matches!(request, InspectionRequest::Synchronize { .. }) {
        if !credential.is_secure() {
            return Err(AccessError::new(AccessErrorKind::Failed, "only a secured connection has sequence numbers"));
        }
        before = stored()?;
    }

    let mut inspector = Inspector::open(device, credential).await?;

    // Another mask is another device at the same address. What is known of the
    // one before does not count for it.
    let mask_version = inspector.facts().descriptor;
    let known = lock(&shared.inspection).snapshot.take().filter(|known| known.mask_version == mask_version);
    let mut snapshot = known.unwrap_or_else(|| Snapshot::new(mask_version));

    // One that did not answer to a key has no levels, most likely. The overview
    // is there to find out.
    let is_worth_it = matches!(snapshot.access_level, Reading::NotRead | Reading::Read(_))
        || matches!(request, InspectionRequest::Overview | InspectionRequest::SetAccessKey { .. });
    match access_key {
        Some(key) if is_worth_it => {
            if let Err(error) = inspector.authorize(&mut snapshot, key).await {
                lock(&shared.inspection).snapshot = Some(snapshot);
                return Err(error);
            }
        }
        // It is about the key of a connection before this one.
        None if snapshot.access_level.value().is_some() => snapshot.access_level = Reading::NotRead,
        _ => {}
    }

    let mut shown = Instant::now();
    let follow = |snapshot: &Snapshot| {
        shared.follow(&mut shown, progress, |inspection| inspection.snapshot = Some(snapshot.clone()))
    };

    let end = match request {
        InspectionRequest::Synchronize { .. } => {
            let after = stored()?;
            lock(&shared.inspection).sequences =
                Some(SynchronizedSequences { ours: (before.0, after.0), device: before.1.zip(after.1) });

            Ok(ScanEnd::Complete)
        }
        InspectionRequest::Overview => inspector.read_overview(&mut snapshot, follow).await,
        InspectionRequest::SetProgrammingMode(is_on) => {
            inspector.set_programming_mode(&mut snapshot, is_on).await.map(|()| ScanEnd::Complete)
        }
        InspectionRequest::SetAccessKey { level, key } => {
            inspector.set_access_key(level, key).await.map(|()| ScanEnd::Complete)
        }
        InspectionRequest::ReadAnalog { channel, count } => {
            inspector.read_analog(channel, count).await.map(|reading| {
                lock(&shared.inspection).analog = Some(reading);

                ScanEnd::Complete
            })
        }
        InspectionRequest::Restart => inspector.restart().await.map(|()| ScanEnd::Complete),
        InspectionRequest::MasterReset { erase_code, channel } => {
            inspector.master_reset(&mut snapshot, erase_code, channel).await.map(|time| {
                lock(&shared.inspection).restart_time = Some(time);

                ScanEnd::Complete
            })
        }
        InspectionRequest::ReadTables(masks) => match masks.profile(mask_version) {
            Some(profile) => inspector.read_tables(&mut snapshot, &profile, follow).await,
            None => Err(AccessError::new(
                AccessErrorKind::Failed,
                format!("the Master Data has nothing on mask {mask_version:04X}"),
            )),
        },
        InspectionRequest::Scan => Ok(inspector.scan(&mut snapshot, follow).await),
        InspectionRequest::FindProperty { object, property } => {
            inspector.find_property(&mut snapshot, object, property).await.map(|()| ScanEnd::Complete)
        }
        InspectionRequest::ReadProperties(properties) => {
            inspector.read_properties(&mut snapshot, &properties, follow).await
        }
        InspectionRequest::WriteProperty { object, property, start, count, data } => inspector
            .write_property(&mut snapshot, object, property, start, count, &data)
            .await
            .map(|()| ScanEnd::Complete),
        InspectionRequest::CallFunction { object, property, data, is_read } => {
            inspector.call_function(object, property, &data, is_read).await.map(|answer| {
                lock(&shared.inspection).answer = Some(answer);

                ScanEnd::Complete
            })
        }
        InspectionRequest::ReadMemory { service, address, length } => {
            inspector.read_memory(&mut snapshot, service, address, length, follow).await
        }
        InspectionRequest::WriteMemory { service, address, data } => {
            inspector.write_memory(&mut snapshot, service, address, &data).await.map(|()| ScanEnd::Complete)
        }
    };

    // Also after a failure: what was read before it is still true.
    lock(&shared.inspection).snapshot = Some(snapshot);
    if let Err(error) = inspector.close().await {
        log::debug!("The device did not confirm the end of the connection: {error}");
    }

    end
}
