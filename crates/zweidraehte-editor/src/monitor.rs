//! Listening to the traffic an interface sees.
//!
//! ```text
//! thread:     open ── recv ── recv ── ... ── lost ── pause ── open ── ...
//!                      │       │              │
//!                      v       v              v
//!                 a recording that both sides know, with a limit
//!                                  │
//! front end:                    poll ── add to the recording it shows
//! ```
//!
//! The thread never waits for the front end, since a server ends a connection
//! whose telegrams are not acknowledged within a second. A front end that does
//! not poll, such as a hidden window, costs no more memory than the limit.
//!
//! In bus monitor mode nothing can be sent, and a [`CaptureConnection`] has no
//! way to. For telegrams the connection is a [`KnxBus`] with a tap, so that
//! [`Capture::send`] can use it: many interfaces have no second one to give.
//! By itself it sends nothing to the bus either.
//!
//! What an operation of this program says to a device is not among that, unless
//! in bus monitor mode: an interface passes on only what is for its client or
//! for a group (03/06/03, table 13). Therefore the operation puts a copy of it
//! into the same recording, by way of [`OwnTraffic`].

use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime};

use tokio::sync::{mpsc, watch};
#[cfg(any(test, feature = "test-fixtures"))]
use zweidraehte_client::security::SeqNumberStore;
use zweidraehte_client::{
    BusError, BusResult, BusTarget, CaptureConnection, CaptureMode, Captured, Direction, FoundInterface,
    IndividualAddress, InterfaceAccess, KnxBus, RoutingTarget, SecureCredentials, SecureTunnelTarget, SecurityStore,
};
#[cfg(any(test, feature = "test-fixtures"))]
use zweidraehte_inspect::fixture::{Assumed, AssumedBus, UNSIGNED_CHAR, UNSIGNED_LONG, families, held};
use zweidraehte_inspect::{Findings, Snapshot};
use zweidraehte_proto::encoding::cemi::CemiMessageCode;
#[cfg(any(test, feature = "test-fixtures"))]
use zweidraehte_proto::pid;

use crate::interface::target_label;
use clock::InterfaceClock;
use inspection::{Job, Shared as SharedInspection, inspect};
use search::SearchedBus;
use sequences::ProjectSequences;

mod clock;
mod directory;
mod files;
mod inspection;
mod key_ring;
mod masks;
mod openings;
mod own;
mod recording;
mod search;
mod sending;
mod sequences;

pub use directory::Directory;
pub use files::{CaptureFileError, CaptureFormat};
pub use inspection::{
    InspectedDevice, Inspection, InspectionRequest, InspectionState, SequenceBehind, SynchronizedSequences,
};
pub use key_ring::{
    IpCredential, IpCredentialKind, KeyRing, ListedAccessKey, ListedDevice, ListedGroup, StoredSequences,
};
pub use masks::Masks;
pub use openings::Openings;
pub use own::OwnTraffic;
pub use recording::{Entry, Event, Frame, Recording, Source};
pub use search::SearchRequest;
pub use sending::{GroupCommand, GroupRequest, SendRefusal, SendRequest, Sending};

/// How many entries a capture keeps. The oldest go first.
///
/// A TP1 line that is never quiet has about 50 telegrams a second, and an
/// acknowledgement to each in bus monitor mode: this is a quarter of an hour of
/// the worst case, and days of an ordinary house.
pub const ENTRY_LIMIT: usize = 100_000;

/// The pause before a lost connection is tried again.
const RETRY_PAUSE: Duration = Duration::from_secs(2);

/// How long the end of the program waits for the interface to be given back.
/// The longest step of an open connection is a server that does not confirm
/// the end of its tunnel within 3 s; its secure session follows.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// What a capture is doing.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub enum CaptureState {
    #[default]
    Stopped,
    Connecting,
    Receiving,
    /// The connection got lost, and is tried again until it is back or the
    /// capture is stopped. The error is that of the last attempt.
    Reconnecting(Arc<BusError>),
    /// The interface is being given back.
    Stopping,
    /// The capture ended by itself: the interface could not be opened, or did
    /// not confirm that it left bus monitor mode.
    /// [`BusError::BusMonitorRefused`] is an interface without that mode.
    Failed(Arc<BusError>),
}

impl CaptureState {
    /// Whether the interface is in use, or about to be.
    pub fn is_running(&self) -> bool {
        !matches!(self, Self::Stopped | Self::Failed(_))
    }
}

/// The traffic of an interface, recorded in the background.
///
/// Dropping it gives the interface back, and waits for that: a program that
/// ended first would leave a USB interface in bus monitor mode.
pub struct Capture {
    recording: Recording,
    /// What the threads recorded since the last poll.
    inbox: Arc<Mutex<Recording>>,
    records_own: Arc<AtomicBool>,
    sequences: ProjectSequences,
    /// Outlives a run, as what was read is still to be seen then.
    inspection: SharedInspection,
    run: Option<Run>,
    retry_pause: Duration,
    /// Open no interface, and look as if one was.
    #[cfg(any(test, feature = "test-fixtures"))]
    stands_in: bool,
}

/// One start of the capture, with the thread that serves it.
struct Run {
    /// Turns true to end the thread. It ends as well if this is dropped.
    stop: watch::Sender<bool>,
    state: Arc<Mutex<CaptureState>>,
    /// Set with every change of `state`, until the front end polls.
    has_changed: Arc<AtomicBool>,
    /// What to do over the connection. `None` where it can only listen.
    requests: Option<mpsc::UnboundedSender<Request>>,
    sending: Arc<Mutex<Sending>>,
    /// Closed once the thread is through; nothing is ever sent.
    finished: Receiver<()>,
    thread: JoinHandle<()>,
}

/// What the thread is asked to do besides listening.
enum Request {
    Send(SendRequest),
    Inspect(Job),
    Search(SearchRequest),
}

impl Default for Capture {
    fn default() -> Self {
        Self::with_limit(ENTRY_LIMIT)
    }
}

impl Capture {
    /// A capture that keeps `limit` entries.
    pub fn with_limit(limit: usize) -> Self {
        Self {
            recording: Recording::new(limit),
            inbox: Arc::new(Mutex::new(Recording::new(limit))),
            records_own: Arc::new(AtomicBool::new(true)),
            sequences: ProjectSequences::default(),
            inspection: SharedInspection::default(),
            run: None,
            retry_pause: RETRY_PAUSE,
            #[cfg(any(test, feature = "test-fixtures"))]
            stands_in: false,
        }
    }

    /// Listen to `target`, and call `notify` from the thread whenever
    /// [`poll`](Self::poll) has something new. What is recorded already stays.
    ///
    /// A capture that runs is stopped first. The new one opens its interface
    /// only after the old one gave its own back, as both may be the same.
    pub fn start(&mut self, target: BusTarget, mode: CaptureMode, notify: impl Fn() + Send + 'static) {
        self.run(target, mode, false, notify);
    }

    /// The same for an interface that was listened to before. One that does not
    /// answer yet is tried again: it may have been programmed, and restart.
    pub fn resume(&mut self, target: BusTarget, mode: CaptureMode, notify: impl Fn() + Send + 'static) {
        self.run(target, mode, true, notify);
    }

    fn run(&mut self, target: BusTarget, mode: CaptureMode, is_known: bool, notify: impl Fn() + Send + 'static) {
        self.inspection.stop();
        let previous = self.run.take().map(|run| {
            run.request_stop();

            run.thread
        });

        let (stop, stopped) = watch::channel(false);
        let (finishing, finished) = channel();
        let state = Arc::new(Mutex::new(CaptureState::Connecting));
        let has_changed = Arc::new(AtomicBool::new(true));
        let sending = Arc::default();
        let (requests, requested) = mpsc::unbounded_channel();

        let is_sender = can_send(&target, mode);
        let listener = Listener {
            source: Source::new(target_label(&target), mode),
            target,
            stopped,
            state: state.clone(),
            has_changed: has_changed.clone(),
            inbox: self.inbox.clone(),
            requested,
            sending: Arc::clone(&sending),
            sequences: self.sequences.clone(),
            inspection: self.inspection.clone(),
            retry_pause: self.retry_pause,
            is_known,
            notify,
        };
        #[cfg(any(test, feature = "test-fixtures"))]
        let stands_in = self.stands_in;
        let thread = std::thread::spawn(move || {
            // A thread that panicked has dropped its connection already.
            if let Some(previous) = previous {
                let _ = previous.join();
            }

            #[cfg(any(test, feature = "test-fixtures"))]
            if stands_in {
                return listener.stand_in(finishing);
            }
            listener.run(finishing);
        });

        let requests = is_sender.then_some(requests);
        self.run = Some(Run { stop, state, has_changed, requests, sending, finished, thread });
    }

    /// Give the interface back. It takes a moment, and [`state`](Self::state)
    /// tells when it is done.
    pub fn stop(&mut self) {
        if let Some(run) = &self.run {
            self.inspection.stop();
            run.request_stop();
        }
    }

    /// Send `request` over the connection that is listened to. It is recorded
    /// like everything else, and [`sending`](Self::sending) tells how it goes.
    ///
    /// # Errors
    ///
    /// Nothing was sent, and nothing will be.
    pub fn send(&mut self, request: impl Into<SendRequest>) -> Result<(), SendRefusal> {
        let run = self.run.as_ref().ok_or(SendRefusal::NotConnected)?;
        if !matches!(self.state(), CaptureState::Receiving) {
            return Err(SendRefusal::NotConnected);
        }
        let requests = run.requests.as_ref().ok_or(SendRefusal::ListensOnly)?;

        *lock(&run.sending) = Sending::UnderWay;

        requests.send(Request::Send(request.into())).map_err(|_| SendRefusal::NotConnected)
    }

    /// Ask `device` for something over the connection that is listened to, and
    /// add the answer to what is `known` of it. [`inspection`](Self::inspection)
    /// tells how it goes. The telegrams are recorded like all others.
    ///
    /// # Errors
    ///
    /// Nothing was sent, and nothing will be. There is one request at a time.
    pub fn inspect(
        &mut self,
        device: InspectedDevice,
        request: InspectionRequest,
        known: Option<Snapshot>,
    ) -> Result<(), SendRefusal> {
        self.ask(Request::Inspect(Job { device, request }), |inspection| inspection.begin(known))
    }

    /// Look for devices on the bus that is listened to, and add them to what is
    /// `known`. [`inspection`](Self::inspection) tells how it goes.
    ///
    /// # Errors
    ///
    /// As for [`inspect`](Self::inspect), which there cannot be one of meanwhile.
    pub fn search(&mut self, request: SearchRequest, known: Findings) -> Result<(), SendRefusal> {
        self.ask(Request::Search(request), |inspection| inspection.begin_search(known))
    }

    fn ask(&self, request: Request, begin: impl FnOnce(&SharedInspection)) -> Result<(), SendRefusal> {
        let run = self.run.as_ref().ok_or(SendRefusal::NotConnected)?;
        if !matches!(self.state(), CaptureState::Receiving) {
            return Err(SendRefusal::NotConnected);
        }
        let requests = run.requests.as_ref().ok_or(SendRefusal::ListensOnly)?;
        if self.inspection.is_under_way() {
            return Err(SendRefusal::Busy);
        }

        begin(&self.inspection);
        requests.send(request).map_err(|_| {
            self.inspection.abandon("the interface is not connected");

            SendRefusal::NotConnected
        })
    }

    /// End a scan or a longer reading after the present service. A write is not
    /// interrupted.
    pub fn stop_inspection(&mut self) {
        self.inspection.stop();
    }

    /// What became of the last [`inspect`](Self::inspect).
    pub fn inspection(&self) -> Inspection {
        self.inspection.get()
    }

    /// Take the sequence numbers of secured telegrams from the project in
    /// `path`. None can be sent without one, or while an operation has it.
    pub fn set_project(&mut self, path: Option<&Path>) {
        self.sequences.set_project(path);
    }

    /// What became of the telegram that was sent last.
    pub fn sending(&self) -> Sending {
        self.run.as_ref().map(|run| lock(&run.sending).clone()).unwrap_or_default()
    }

    /// Take over what was recorded in the meantime. Returns whether there was
    /// anything, or whether the state is another.
    pub fn poll(&mut self) -> bool {
        let recorded = lock(&self.inbox).take();
        let has_recorded = !recorded.is_empty();
        self.recording.append(recorded);

        let has_changed = self.run.as_ref().is_some_and(|run| run.has_changed.swap(false, Ordering::Relaxed));

        has_recorded || has_changed
    }

    pub fn state(&self) -> CaptureState {
        let Some(run) = &self.run else { return CaptureState::Stopped };
        let state = lock(&run.state).clone();

        // The thread sets a state of rest before it ends. One that ended in
        // any other did so in a panic.
        if state.is_running() && run.thread.is_finished() && lock(&run.state).is_running() {
            return CaptureState::Failed(Arc::new(BusError::WorkerGone));
        }

        state
    }

    /// What takes the traffic of this program's own operations into the
    /// recording, whether an interface is listened to or not.
    pub fn own_traffic(&self) -> OwnTraffic {
        OwnTraffic { inbox: self.inbox.clone(), is_recorded: self.records_own.clone() }
    }

    pub fn records_own(&self) -> bool {
        self.records_own.load(Ordering::Relaxed)
    }

    /// Record our own traffic from now on, or no longer.
    pub fn set_records_own(&mut self, is_recorded: bool) {
        self.records_own.store(is_recorded, Ordering::Relaxed);
    }

    /// What was recorded up to the last [`poll`](Self::poll).
    pub fn recording(&self) -> &Recording {
        &self.recording
    }

    /// Open no interface from now on, and look as if one was.
    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn stand_in(&mut self) {
        self.stands_in = true;
    }

    /// Record `event` as if an interface had delivered it.
    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn record(&self, event: Event) {
        lock(&self.inbox).push(Entry { time: SystemTime::UNIX_EPOCH, event });
    }

    /// Replace what was recorded by the telegram log in `file`. Returns how many
    /// of its telegrams are in a format that cannot be read. A log that is too
    /// long loses its beginning, as a recording does.
    pub fn open(&mut self, file: &Path) -> Result<usize, CaptureFileError> {
        let opened = files::open(file, self.recording.limit())?;
        lock(&self.inbox).clear();
        self.recording = opened.recording;

        Ok(opened.skipped)
    }

    /// Forget what was recorded. A capture that runs goes on.
    pub fn clear(&mut self) {
        lock(&self.inbox).clear();
        self.recording.clear();
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        let Some(run) = self.run.take() else { return };
        self.inspection.stop();
        run.request_stop();

        // Either way there is nothing more to do: the thread is through, or
        // the interface does not answer.
        let _ = run.finished.recv_timeout(CLOSE_TIMEOUT);
    }
}

impl Run {
    fn request_stop(&self) {
        let mut state = lock(&self.state);

        // Under the lock, so that it does not replace a state of rest that the
        // thread has just set.
        if state.is_running() {
            *state = CaptureState::Stopping;
            self.has_changed.store(true, Ordering::Relaxed);
        }
        self.stop.send_replace(true);
    }
}

fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().expect("no holder of the lock panics")
}

/// What to listen to the bus of `found` through, or `None` if there is no way.
/// One that takes only secure tunnels needs `credentials`.
///
/// A router without tunnels is listened to by routing. That needs no address of
/// our own, as nothing is sent.
///
/// TODO: A secured routing group takes the backbone key of a project.
pub fn capture_target(found: &FoundInterface, credentials: Option<&SecureCredentials>) -> Option<BusTarget> {
    match &found.access {
        InterfaceAccess::Ip { control, tunnelling: true, secured, .. } if secured.tunnelling => {
            Some(BusTarget::IpSecureTunnel(SecureTunnelTarget::new(*control, credentials?.clone())))
        }
        InterfaceAccess::Ip { tunnelling: false, routing: Some(group), secured, .. } if !secured.routing => {
            let mut target = RoutingTarget::new(IndividualAddress::new(0, 0, 0));
            target.group = *group;

            Some(BusTarget::IpRouting(target))
        }
        _ => found.target(),
    }
}

/// Whether a connection to `target` in `mode` can send to a group address.
pub fn can_send(target: &BusTarget, mode: CaptureMode) -> bool {
    mode == CaptureMode::Telegrams && !matches!(target, BusTarget::IpRouting(_) | BusTarget::IpDeviceManagement(_))
}

// ================================================================================
// The thread
// ================================================================================

/// What the thread of one [`Run`] needs.
struct Listener<N> {
    target: BusTarget,
    /// The medium is that of the connection that is open.
    source: Source,
    stopped: watch::Receiver<bool>,
    state: Arc<Mutex<CaptureState>>,
    has_changed: Arc<AtomicBool>,
    inbox: Arc<Mutex<Recording>>,
    requested: mpsc::UnboundedReceiver<Request>,
    sending: Arc<Mutex<Sending>>,
    sequences: ProjectSequences,
    inspection: SharedInspection,
    retry_pause: Duration,
    /// It had a connection to this interface before.
    is_known: bool,
    notify: N,
}

impl<N: Fn()> Listener<N> {
    /// Listen until told to stop. `_finishing` is dropped at the end, which
    /// [`Capture`] waits for when it is dropped.
    fn run(mut self, _finishing: Sender<()>) {
        let result = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(runtime) => runtime.block_on(self.listen()),
            Err(error) => Err(error.into()),
        };

        // One that was requested just before the end was never looked at.
        self.inspection.abandon("the monitor was stopped");
        self.set_state(match result {
            Ok(()) => CaptureState::Stopped,
            Err(error) => CaptureState::Failed(Arc::new(error)),
        });
    }

    /// Be connected until told to stop, without an interface.
    #[cfg(any(test, feature = "test-fixtures"))]
    fn stand_in(mut self, _finishing: Sender<()>) {
        self.set_state(CaptureState::Receiving);

        let runtime = tokio::runtime::Builder::new_current_thread().build().expect("no driver is needed");
        runtime.block_on(async {
            let mut device = assumed_device();

            while let Some(request) = self.next_request().await {
                let request = match request {
                    Request::Send(request) => request,
                    Request::Inspect(job) => {
                        let (progress, _progressing) = mpsc::unbounded_channel();
                        inspection::perform(&mut device, job, &self.inspection, &self.sequences, &progress).await;
                        self.note_change();
                        continue;
                    }
                    Request::Search(request) => {
                        // The assumed bus never waits, so another thread has to
                        // tell of what is found.
                        let (progress, mut progressing) = mpsc::unbounded_channel();
                        let has_changed = Arc::clone(&self.has_changed);
                        std::thread::spawn(move || {
                            while progressing.blocking_recv().is_some() {
                                has_changed.store(true, Ordering::Relaxed);
                            }
                        });
                        search::search(&mut assumed_bus(), request, &self.inspection, &progress).await;
                        self.note_change();
                        continue;
                    }
                };
                if let SendRequest::Secured { .. } = request
                    && let Err(error) = self.sequences.reserve_client_seq(1)
                {
                    self.set_sending(Sending::Failed(Arc::new(error.into())));
                    continue;
                }
                if let Some(confirmation) = request.confirmation() {
                    self.record(Event::Frame(Frame::own(confirmation, None)));
                }
                self.set_sending(Sending::Done);
            }
        });
        self.set_state(CaptureState::Stopped);
    }

    async fn listen(&mut self) -> BusResult<()> {
        let mut had_connection = self.is_known;

        while !self.is_stopped() {
            // Opening is not interrupted by a stop. Half of it would leave a
            // USB interface in bus monitor mode, or a server with a tunnel
            // that nobody uses for two minutes. It has time limits of its own.
            let error = match self.open().await {
                Ok(connection) => {
                    had_connection = true;

                    let ended = match connection {
                        Connection::Bus(bus) => self.converse(*bus).await,
                        Connection::Capture(connection) => self.receive(connection).await,
                    };
                    match ended {
                        Ok(()) => return Ok(()),
                        Err(Ended::NotClosed(error)) => return Err(error),
                        Err(Ended::Lost(error)) => {
                            let error = Arc::new(error);
                            self.record(Event::Disconnected(error.clone()));

                            error
                        }
                    }
                }
                Err(_) if self.is_stopped() => return Ok(()),
                // An interface that never answered was probably chosen wrongly,
                // and one without bus monitor mode does not get it by waiting.
                Err(error) if !had_connection || matches!(error, BusError::BusMonitorRefused) => return Err(error),
                // No entry for each attempt: a night without the interface
                // would push everything else out of the recording.
                Err(error) => Arc::new(error),
            };

            self.set_state(CaptureState::Reconnecting(error));
            let _ = tokio::time::timeout(self.retry_pause, self.stopped.wait_for(|stopped| *stopped)).await;
        }

        Ok(())
    }

    /// The next thing to do, or `None` once this was told to stop.
    ///
    /// Cancel-safe: dropping the future loses nothing.
    async fn next_request(&mut self) -> Option<Request> {
        tokio::select! {
            // An error as well: the sender is gone with the `Capture`.
            _ = self.stopped.wait_for(|stopped| *stopped) => None,
            Some(request) = self.requested.recv() => Some(request),
        }
    }

    async fn open(&self) -> BusResult<Connection> {
        if !can_send(&self.target, self.source.mode) {
            return CaptureConnection::open(&self.target, self.source.mode).await.map(Connection::Capture);
        }

        // The tap is called in the middle of the driver's work, so it only
        // notes when that was.
        let (passed_on, passing) = mpsc::unbounded_channel();
        let tap = move |direction, cemi: &[u8], _medium| {
            // Nobody listens any more while the connection is being closed.
            let _ = passed_on.send(Passed { arrival: SystemTime::now(), direction, octets: cemi.into() });
        };
        // No keys: whoever sends brings the one it takes.
        let security = SecurityStore::with_store(Box::new(self.sequences.clone()));
        let bus = KnxBus::builder().with_security(security).with_tap(tap);
        let (bus, time_base) = bus.connect_timed(&self.target).await?;

        Ok(Connection::Bus(Box::new(OpenBus { bus, passing, time_base })))
    }

    /// Record what goes over a connection that can send, and send what is
    /// requested, until told to stop.
    async fn converse(&mut self, OpenBus { bus, mut passing, time_base }: OpenBus) -> Result<(), Ended> {
        self.source.medium = bus.medium();
        let mut clock = InterfaceClock::new(time_base, self.source.medium);
        self.record(Event::Connected(self.source.clone()));
        self.set_state(CaptureState::Receiving);

        // It goes on beside the listening, which records its telegrams.
        let (progress, mut progressing) = mpsc::unbounded_channel();
        let mut inspecting: Option<Pin<Box<dyn Future<Output = ()> + '_>>> = None;

        loop {
            let request = tokio::select! {
                () = async { inspecting.as_mut().expect("checked by the condition").await }, if inspecting.is_some() => {
                    inspecting = None;
                    self.note_change();
                    continue;
                }
                // There is always a sender left, the one above.
                Some(()) = progressing.recv() => {
                    self.note_change();
                    continue;
                }
                request = self.next_request() => request,
                passed = passing.recv() => {
                    let Some(passed) = passed else { break };
                    self.record_passed(passed, clock.as_mut());
                    continue;
                }
            };
            let request = match request {
                Some(Request::Send(request)) => request,
                Some(Request::Inspect(job)) => {
                    inspecting = Some(Box::pin(inspect(
                        &bus,
                        job,
                        self.inspection.clone(),
                        self.sequences.clone(),
                        progress.clone(),
                    )));
                    continue;
                }
                Some(Request::Search(request)) => {
                    let (inspection, progress, bus) = (self.inspection.clone(), progress.clone(), &bus);
                    inspecting = Some(Box::pin(async move {
                        search::search(&mut SearchedBus(bus), request, &inspection, &progress).await;
                    }));
                    continue;
                }
                None => {
                    // The bus ends its connection to the device as well.
                    drop(inspecting);
                    self.inspection.abandon("the monitor was stopped");

                    return bus.disconnect().await.map_err(Ended::NotClosed);
                }
            };

            let outcome = request.send_over(&bus).await;
            self.set_sending(outcome.map_or_else(|error| Sending::Failed(Arc::new(error)), |()| Sending::Done));
        }

        // The tap is gone with the connection.
        drop(inspecting);
        self.inspection.abandon("the connection to the interface was lost");
        let error = bus.disconnect().await.err().unwrap_or(BusError::Disconnected);
        // What was requested meanwhile must not go out once it is back.
        while let Ok(request) = self.requested.try_recv() {
            match request {
                Request::Send(_) => self.set_sending(Sending::Failed(Arc::new(BusError::Disconnected))),
                Request::Inspect(_) | Request::Search(_) => {
                    self.inspection.abandon("the connection to the interface was lost")
                }
            }
        }

        Err(Ended::Lost(error))
    }

    fn record_passed(&self, Passed { arrival, direction, octets }: Passed, clock: Option<&mut InterfaceClock>) {
        let code = octets.first().copied().map(CemiMessageCode::from);
        // Its confirmation follows, with the same telegram.
        if direction == Direction::Sent && code == Some(CemiMessageCode::LDataReq) {
            return;
        }

        let time = match direction {
            Direction::Received => clock.map_or(arrival, |clock| clock.time_of(&octets, arrival)),
            _ => arrival,
        };
        let is_own = direction == Direction::Sent || code == Some(CemiMessageCode::LDataCon);
        let medium = self.source.medium;
        let frame = if is_own { Frame::own(octets, medium) } else { Frame::new(octets, medium) };

        self.record_at(time, Event::Frame(frame));
    }

    /// Record what comes over `connection`, until told to stop.
    async fn receive(&mut self, mut connection: CaptureConnection) -> Result<(), Ended> {
        self.source.medium = connection.medium();
        let mut clock = InterfaceClock::new(connection.time_base(), self.source.medium);
        self.record(Event::Connected(self.source.clone()));
        self.set_state(CaptureState::Receiving);

        loop {
            let captured = tokio::select! {
                // An error as well: the sender is gone with the `Capture`.
                _ = self.stopped.wait_for(|stopped| *stopped) => {
                    return connection.close().await.map_err(Ended::NotClosed);
                }
                captured = connection.recv() => captured,
            };

            match captured {
                Ok(Captured::Frame(octets)) => {
                    let arrival = SystemTime::now();
                    let time = clock.as_mut().map_or(arrival, |clock| clock.time_of(&octets, arrival));
                    let medium = self.source.medium;
                    self.record_at(time, Event::Frame(Frame::new(octets, medium)));
                }
                Ok(Captured::Lost(count)) => self.record(Event::FramesLost(count)),
                Ok(other) => log::warn!("The capture does not know what to do with {other:?}"),
                Err(error) => {
                    // The interface may be there still, and in bus monitor
                    // mode. The first error is the one that tells something.
                    if let Err(error) = connection.close().await {
                        log::debug!("The lost connection could not be closed: {error}");
                    }

                    return Err(Ended::Lost(error));
                }
            }
        }
    }

    fn is_stopped(&self) -> bool {
        *self.stopped.borrow() || self.stopped.has_changed().is_err()
    }

    fn record(&self, event: Event) {
        self.record_at(SystemTime::now(), event);
    }

    fn record_at(&self, time: SystemTime, event: Event) {
        lock(&self.inbox).push(Entry { time, event });
        (self.notify)();
    }

    fn set_sending(&self, new: Sending) {
        *lock(&self.sending) = new;
        self.note_change();
    }

    fn note_change(&self) {
        self.has_changed.store(true, Ordering::Relaxed);
        (self.notify)();
    }

    fn set_state(&self, new: CaptureState) {
        {
            let mut state = lock(&self.state);

            // A capture that was told to stop shows nothing else until it is.
            if matches!(*state, CaptureState::Stopping) && new.is_running() {
                return;
            }
            *state = new;
            self.has_changed.store(true, Ordering::Relaxed);
        }
        (self.notify)();
    }
}

/// What a [stand-in](Capture::stand_in) has on its bus: a System B device with
/// a little memory, and in it a table of two group addresses with their
/// associations.
#[cfg(any(test, feature = "test-fixtures"))]
fn assumed_device() -> Assumed {
    let is_system_b = |device: &Assumed| device.descriptor == 0x07B0;
    let mut device = families().into_iter().find(is_system_b).expect("the family is among them");
    device.memory = (0x4000..0x4100).map(|address| (address, address as u8)).collect();
    device.objects[0].push(held(pid::device::PROGMODE, UNSIGNED_CHAR, 1, &[0]));
    // Locked, and anybody has the level below that.
    device.access_keys = Some(vec![0x1122_3344, u32::MAX, u32::MAX]);
    device.channels = vec![(1, 190), (4, 122)];

    let tables: [(u16, u32, &[u8]); 2] =
        [(1, 0x4080, &[0, 2, 0x08, 0x01, 0x08, 0x02]), (2, 0x40A0, &[0, 2, 1, 1, 2, 3])];
    for (object, address, table) in tables {
        let reference = held(pid::TABLE_REFERENCE, UNSIGNED_LONG, 1, &address.to_be_bytes());
        device.objects[usize::from(object)].push(reference);
        device.memory.extend((address..).zip(table.iter().copied()));
    }

    device
}

/// The devices that a search with a [stand-in](Capture::stand_in) finds. Two in
/// programming mode still have the address they were delivered with.
#[cfg(any(test, feature = "test-fixtures"))]
fn assumed_bus() -> AssumedBus {
    let device = |device| IndividualAddress::new(1, 1, device);
    let factory = IndividualAddress::new(15, 15, 255);

    AssumedBus {
        devices: vec![
            (device(5), Some(0x07B0), Some([0, 0xFA, 1, 2, 3, 4])),
            (device(100), Some(0x0705), Some([0, 0xFA, 1, 2, 3, 5])),
            (device(101), None, None),
        ],
        rounds: [vec![(factory, Some([0, 0xFA, 9, 9, 9, 1]))], vec![
            (factory, Some([0, 0xFA, 9, 9, 9, 1])),
            (factory, None),
        ]]
        .into(),
        ..AssumedBus::default()
    }
}

/// An open connection, by what it can do.
enum Connection {
    Bus(Box<OpenBus>),
    Capture(CaptureConnection),
}

/// A connection that can send.
struct OpenBus {
    bus: KnxBus,
    /// Ends with the connection.
    passing: mpsc::UnboundedReceiver<Passed>,
    /// See [`CaptureConnection::time_base`].
    time_base: Option<u32>,
}

/// A cEMI message that went over an [`OpenBus`].
struct Passed {
    arrival: SystemTime,
    direction: Direction,
    octets: Box<[u8]>,
}

/// How a connection came to its end, other than by a stop that went well.
enum Ended {
    Lost(BusError),
    /// It was to be closed, and the interface did not confirm that.
    NotClosed(BusError),
}

#[cfg(test)]
mod tests;
