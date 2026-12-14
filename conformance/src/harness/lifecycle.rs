//! Parent-side DUT child-process lifecycle.
//!
//! [`ChildLifecycle`] speaks the postcard IPC protocol defined in
//! [`crate::ipc::protocol`] and exposes a strictly request/response step
//! API.
//!
//! ```text
//!        spawn_and_wait_roi()           step(Inject)           wait_for_exit()
//! Dead ──────────────────────▶ Running ────────────────▶ Running
//!                                 │                         │
//!                                 │     step(PowerCycle)    │
//!                                 └───────────▶ Exiting ───▶ Dead ──▶ respawn
//! ```
//!
//! # State machine
//!
//! Every public method documents which states it is callable from and
//! which states it may transition to. Invalid transitions return a
//! descriptive `io::Error(Other, ...)`.
//!
//! # Frame buffer
//!
//! Between step calls, [`DutMessage::UnsolicitedFrame`]s arriving on
//! the socket are buffered in `unsolicited_frames`. Steps that want to
//! observe outgoing traffic (the `Expect*` test steps) drain the
//! buffer first via [`ChildLifecycle::pop_unsolicited`] and fall
//! through to [`ChildLifecycle::next_frame`] only when the buffer is
//! empty.
//!
//! # Runtime
//!
//! Nothing here is tied to an async runtime: both halves of the one
//! concurrency primitive ([`read_before`] — a socket read raced
//! against a deadline) are driven by async-io's own reactor thread, so
//! a runner may be a tokio program, a smol program, or anything else.
//! Embassy belongs to the DUT *child*, which is the device stack; the
//! parent-side harness deliberately keeps out of it.

use std::collections::VecDeque;
use std::io;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command};
use std::time::SystemTime;

use core::pin::Pin;
use core::time::Duration;

use async_io::{Async, Timer};
use futures_lite::future::or;

use zweidraehte_proto::messages::knx::ServiceType;

use super::frame_source::{CapturedLinkLayerMessage, FrameSource, TaggedFrame};
use crate::ipc::framing::{FrameReader, write_msg_async};
use crate::ipc::protocol::{CapturedFrame, DutMessage, ExitReason, RunnerMessage};
use crate::ipc::shm::SharedMemory;

use crate::logger::{self, LogEntry};

/// Cargo links sibling binaries in parallel, so artifacts from one build can
/// legitimately have slightly different modification times.
const SAME_BUILD_GRACE: Duration = Duration::from_secs(60);

/// How long a step may take to answer with its `StepComplete`. The DUT
/// answers as soon as its stack has gone quiet, a few milliseconds after
/// the command, so this only bounds a lost or never-sent reply: without
/// it, such a step would hang the whole run instead of failing its case.
const STEP_COMPLETE_TIMEOUT: Duration = Duration::from_secs(10);

// ============================================================================
// Concurrency primitive
// ============================================================================

/// The runner's end of a DUT's socket, with the reader that owns its
/// partly read frames.
struct DutSocket {
    stream: Async<UnixStream>,
    frames: FrameReader,
}

impl DutSocket {
    fn new(stream: Async<UnixStream>) -> Self {
        Self { stream, frames: FrameReader::new() }
    }

    /// The next message; `None` on EOF. Cancellation-safe
    /// ([`FrameReader`]), which [`read_before`] relies on.
    async fn read(&mut self) -> io::Result<Option<DutMessage>> {
        self.frames.read_msg(&self.stream).await
    }
}

/// Race one socket read against a deadline.
///
/// `Some(result)` when the socket answered first (the inner
/// `Option<DutMessage>` is `None` on EOF); `None` when the deadline
/// won. A message the deadline cut into stays buffered in the socket's
/// reader for the next read.
///
/// This is the harness's only concurrent construct. Both futures are
/// backed by async-io's reactor, which keeps the whole parent side
/// runtime-agnostic — see the module docs.
async fn read_before(socket: &mut DutSocket, deadline: Pin<&mut Timer>) -> Option<io::Result<Option<DutMessage>>> {
    or(async { Some(socket.read().await) }, async {
        deadline.await;
        None
    })
    .await
}

// ============================================================================
// DUT mode
// ============================================================================

/// Which DUT binary a [`ChildLifecycle`] manages. Fixed at construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DutMode {
    /// `conformance-dut-bcu1` — BCU1 family (mask 0012h), the polling
    /// micro stack.
    Bcu1,
    /// `conformance-dut-systemb` — System B family (mask 07B0h), no
    /// Data Secure.
    SystemB,
    /// `conformance-dut-systemb-secure` — System B family with Data Secure.
    SystemBSecure,
    /// `conformance-dut-systemb-rf` — the System B KNX-RF light switch
    /// (mask 27B0h), exchanging RF telegrams.
    SystemBRf,
    /// `conformance-dut-systemb-rf-secure` — the same light switch with
    /// Data Secure.
    SystemBRfSecure,
    /// `conformance-dut-systemb-ip-data-secure` — the System B KNX/IP
    /// light switch (mask 57B0h) with Data Secure and plain routing,
    /// exchanging UDP datagrams.
    SystemBIpDataSecure,
    /// `conformance-dut-system7` — System 7 family (mask 0705h).
    System7,
    /// `conformance-dut-system7-secure` — System 7 family with Data
    /// Secure.
    System7Secure,
    /// `conformance-dut-bcu2` — BCU2 family (mask 0020h), the
    /// no-async `zweidraehte-microdevice` stack.
    Bcu2,
    /// `conformance-dut-bcu2-secure` — mask 0021h with the micro Data
    /// Secure profile and APDU-40 extended frames.
    Bcu2Secure,
    /// The same mask-0021h composition booted with the ordinary BCU2
    /// application for base-profile EITT templates.
    Bcu2SecureBase,
    /// `conformance-dut-micro-system7` — System 7 family (mask 0705h),
    /// the no-async `zweidraehte-microdevice` stack.
    MicroSystem7,
    /// `conformance-dut-micro-system7-secure` — the same polling System 7
    /// family with the composable Data Secure profile.
    MicroSystem7Secure,
}

impl DutMode {
    fn binary_name(self) -> &'static str {
        match self {
            Self::Bcu1 => "conformance-dut-bcu1",
            Self::SystemB => "conformance-dut-systemb",
            Self::SystemBSecure => "conformance-dut-systemb-secure",
            Self::SystemBRf => "conformance-dut-systemb-rf",
            Self::SystemBRfSecure => "conformance-dut-systemb-rf-secure",
            Self::SystemBIpDataSecure => "conformance-dut-systemb-ip-data-secure",
            Self::System7 => "conformance-dut-system7",
            Self::System7Secure => "conformance-dut-system7-secure",
            Self::Bcu2 => "conformance-dut-bcu2",
            Self::Bcu2Secure => "conformance-dut-bcu2-secure",
            Self::Bcu2SecureBase => "conformance-dut-bcu2-secure-base",
            Self::MicroSystem7 => "conformance-dut-micro-system7",
            Self::MicroSystem7Secure => "conformance-dut-micro-system7-secure",
        }
    }
}

// ============================================================================
// Internal state
// ============================================================================

enum LifecycleState {
    Dead,
    Running {
        child: Child,
        socket: DutSocket,
    },
    /// Set by [`ChildLifecycle::step`] when the DUT replied with
    /// `Exiting` instead of `StepComplete`. The caller (usually the
    /// test runner) knows to wait for EOF + respawn.
    Exiting {
        child: Child,
        socket: DutSocket,
        /// Preserved for diagnostics / future use; the current runner
        /// only needs the state transition.
        #[allow(dead_code)]
        reason: ExitReason,
    },
}

impl LifecycleState {
    fn socket(&mut self) -> Option<&mut DutSocket> {
        match self {
            Self::Running { socket, .. } | Self::Exiting { socket, .. } => Some(socket),
            Self::Dead => None,
        }
    }

    #[allow(dead_code)]
    fn is_dead(&self) -> bool {
        matches!(self, Self::Dead)
    }
}

// ============================================================================
// ChildLifecycle
// ============================================================================

pub struct ChildLifecycle {
    shm: SharedMemory,
    state: LifecycleState,
    mode: DutMode,
    /// Monotonic counter for step `seq` values. Wraps at `u32::MAX`
    /// but a single test run never exceeds ~100 000 steps.
    next_seq: u32,
    /// Buffered outbox frames waiting to be consumed by `Expect*`
    /// steps. Each entry carries a [`FrameSource`] tag recording
    /// whether it came from a `StepComplete` batch, an
    /// `UnsolicitedFrame`, or a post-respawn ROI scan — so mismatch
    /// diagnostics can explain "this frame was a late retransmit, not
    /// your expected response".
    unsolicited_frames: VecDeque<TaggedFrame>,
    /// Avoid repeating the same stale-binary warning after every DUT
    /// restart in a long conformance run.
    binary_age_checked: bool,
}

impl ChildLifecycle {
    /// Create a new lifecycle for `mode` over a blank shared-memory
    /// region. Does NOT spawn the child — call
    /// [`spawn_and_wait_roi`](Self::spawn_and_wait_roi) next, which is
    /// where the DUT reads the blank region and seeds its own factory
    /// defaults into it.
    pub fn new(mode: DutMode) -> io::Result<Self> {
        // `SharedMemory::create` hands back a zeroed region, which is
        // exactly the "blank flash" the DUT expects. Nothing here needs
        // to know what a snapshot of `mode` looks like — see the
        // module docs on why the parent stays out of that.
        let shm = SharedMemory::create()?;
        Ok(Self {
            shm,
            state: LifecycleState::Dead,
            mode,
            next_seq: 0,
            unsolicited_frames: VecDeque::new(),
            binary_age_checked: false,
        })
    }

    pub fn mode(&self) -> DutMode {
        self.mode
    }

    pub fn is_child_running(&self) -> bool {
        matches!(self.state, LifecycleState::Running { .. })
    }

    // ========================================================================
    // Lifecycle transitions
    // ========================================================================

    /// Spawn the child (if not already running), wait for its `Ready`
    /// and `RoiComplete` lifecycle events. On return, the child is in
    /// the `Running` state and ready to accept [`step`](Self::step)
    /// calls. ROI frames received during startup become
    /// [`unsolicited_frames`] so tests that care about ROI order
    /// (e.g. section 1.4.1.6) can still observe them.
    ///
    /// Callable from: `Dead`. If already `Running`, returns `Ok(())`.
    pub async fn spawn_and_wait_roi(&mut self) -> io::Result<()> {
        if self.is_child_running() {
            return Ok(());
        }

        self.reap_any_child();
        self.spawn_child_binary(self.mode.binary_name()).await?;
        self.wait_for_ready().await?;
        self.wait_for_roi_complete().await?;

        Ok(())
    }

    /// Forcibly kill the child (if any), reaping the process and
    /// clearing state. Idempotent. Any buffered unsolicited frames
    /// are discarded.
    pub async fn kill(&mut self) {
        match std::mem::replace(&mut self.state, LifecycleState::Dead) {
            LifecycleState::Running { mut child, .. } | LifecycleState::Exiting { mut child, .. } => {
                let _ = child.kill();
                let _ = child.wait();
            }
            LifecycleState::Dead => {}
        }
        self.unsolicited_frames.clear();
    }

    /// Blank shared memory so the next DUT to map it boots factory-
    /// fresh, seq tail included.
    ///
    /// Call after [`kill`](Self::kill) and before
    /// [`spawn_and_wait_roi`](Self::spawn_and_wait_roi) if you need a
    /// factory-fresh DUT (`TestStep::FullReset`).
    ///
    /// Zeroing is all a full reset needs: the DUT reads a blank region as
    /// a factory-fresh device and installs its own conformance setup, and
    /// the secure DUTs reseed their sequence region. The parent never
    /// learns what any of the DUT's types are.
    pub fn reset_shared_memory(&mut self) {
        self.shm.blank();
    }

    /// Factory-reset the DUT as a single transactional unit: kill the
    /// current child → blank SHM → respawn and wait for ROI, at which
    /// point the fresh child has re-seeded the region from its own
    /// factory defaults.
    ///
    /// Keeping the sequence in one method makes it all-or-nothing: on
    /// any intermediate failure the lifecycle ends in `Dead` (never
    /// wedged between sub-steps), and the caller's next command will
    /// auto-respawn. Buffered unsolicited frames are discarded either
    /// way so the next suite doesn't inherit leftover ROI.
    pub async fn full_reset(&mut self) -> io::Result<()> {
        self.kill().await;
        self.reset_shared_memory();
        // Always discard buffered unsolicited frames — even on partial
        // failure, what's buffered no longer reflects the DUT we're
        // about to run.
        self.discard_unsolicited();
        self.spawn_and_wait_roi().await?;
        // Drop the fresh DUT's startup ROI scan — `full_reset` is
        // used as teardown, so the next suite shouldn't inherit ROI
        // frames.
        self.discard_unsolicited();
        Ok(())
    }

    // ========================================================================
    // Step-driven command flow
    // ========================================================================

    /// Send a command and read the matching reply. Used for every
    /// request/response command (inject, trigger, programming mode).
    ///
    /// On `StepComplete`, the captured frames are appended to
    /// `unsolicited_frames` so subsequent `Expect` steps can consume
    /// them. The count of newly-appended frames is returned.
    ///
    /// On `Exiting` (`A_Restart` triggered the exit), the lifecycle
    /// transitions through `Exiting → Dead → Running` automatically:
    /// it drains the socket to EOF, reaps the child, respawns, and
    /// waits for `RoiComplete`. Tests don't need a separate
    /// `WaitForRestart` step.
    ///
    /// Callable from: `Running`. Errors if the child is not running.
    pub async fn step(&mut self, mut make_cmd: impl FnMut(u32) -> RunnerMessage) -> io::Result<usize> {
        // A previous step may have triggered an `A_Restart` and left
        // the child dead. Respawn transparently with the default
        // ROI-discard policy. Tests that want to observe
        // post-restart ROI use `TestStep::WaitForRestart` to
        // preempt this by respawning with `preserve_roi=true`
        // first.
        let seq = self.next_seq();
        let cmd = make_cmd(seq);

        self.write_command(&cmd).await?;

        self.read_until_step_complete(seq).await
    }

    /// Variant of [`step`] for lifecycle-terminating commands
    /// (`PowerCycle`, `MasterReset`). These receive `Exiting` + EOF
    /// rather than `StepComplete`. On return the child is dead; the caller
    /// may explicitly respawn it or let the next ordinary step do so.
    ///
    /// `timeout` bounds how long to wait for the DUT to exit; if
    /// exceeded, the child is force-killed and reaped.
    pub async fn step_exiting(&mut self, cmd: RunnerMessage, timeout: Duration) -> io::Result<ExitReason> {
        self.write_command(&cmd).await?;

        let reason = self.wait_for_exit(timeout).await?;
        // Drain EOF, reap the child — the next step's
        // `auto_respawn_if_dead` brings up a fresh DUT.
        self.drain_to_eof().await;
        self.mark_dead();
        Ok(reason)
    }

    /// Pop the next buffered outbox frame from the DUT, if any.
    /// Returns `None` when the buffer is empty — callers should then
    /// fall through to [`next_frame`](Self::next_frame) to wait for
    /// more. The returned [`TaggedFrame`] exposes the frame's
    /// provenance for diagnostic output.
    pub fn pop_unsolicited(&mut self) -> Option<TaggedFrame> {
        self.unsolicited_frames.pop_front()
    }

    /// Wait (with timeout) for the next frame from the DUT. Reads
    /// socket messages and pulls captured frames out of
    /// `StepComplete` / `UnsolicitedFrame`. Log messages and
    /// `RoiComplete` in the stream are handled transparently
    /// (forwarded to the logger / ignored respectively).
    ///
    /// Returns `Ok(Some(frame))` when a frame is available,
    /// `Ok(None)` on timeout, and `Err` on socket failure. The
    /// returned [`TaggedFrame`] carries a [`FrameSource`] so callers
    /// can surface provenance in mismatch diagnostics.
    pub async fn next_frame(&mut self, timeout: Duration) -> io::Result<Option<TaggedFrame>> {
        if let Some(frame) = self.pop_unsolicited() {
            return Ok(Some(frame));
        }

        // If the child is dead (previous step's A_Restart), respawn
        // transparently and try reading from the fresh DUT. Post-
        // respawn ROI is discarded by default — use
        // `auto_respawn_if_dead(true)` via `WaitForRestart` to keep
        // ROI around for tests that want to observe it.
        if !self.is_child_running() {
            self.auto_respawn_if_dead(false).await?;

            if let Some(frame) = self.pop_unsolicited() {
                return Ok(Some(frame));
            }
        }

        let deadline = Timer::after(timeout);
        let mut deadline = std::pin::pin!(deadline);

        loop {
            if let Some(frame) = self.pop_unsolicited() {
                return Ok(Some(frame));
            }

            let socket = match self.state.socket() {
                Some(s) => s,
                None => return Ok(None),
            };

            match read_before(socket, deadline.as_mut()).await {
                Some(Ok(Some(msg))) => {
                    if let Some(frame) = self.ingest_dut_message(msg) {
                        return Ok(Some(frame));
                    }
                    // continue — message was a log / RoiComplete /
                    // lifecycle event that next_frame swallows
                }
                Some(Ok(None)) => {
                    self.mark_dead();

                    return Ok(None);
                }
                Some(Err(e)) => {
                    self.mark_dead();

                    return Err(e);
                }
                None => return Ok(None),
            }
        }
    }

    /// Discard every buffered unsolicited frame. Used by
    /// `TestStep::Drain` between tests so one test's leftover
    /// response doesn't match another's `Expect`.
    pub fn discard_unsolicited(&mut self) {
        self.unsolicited_frames.clear();
    }

    /// Respawn the child if it exited. Called at step boundaries so
    /// one test's `A_Restart` leaves the fresh DUT ready for the next
    /// step.
    ///
    /// `preserve_roi` controls what happens to the post-respawn
    /// read-on-init scan:
    ///
    /// - `false` (default): ROI frames are discarded so they don't
    ///   poison the next test's expects. Most tests want this.
    /// - `true`: ROI frames stay in the unsolicited buffer so the
    ///   caller can observe them. Used by `TestStep::WaitForRestart`
    ///   / test 1.4.1.6 which actually wants to verify the ROI scan.
    pub async fn auto_respawn_if_dead(&mut self, preserve_roi: bool) -> io::Result<()> {
        self.reap_exited_child()?;

        if !matches!(self.state, LifecycleState::Dead) {
            return Ok(());
        }

        // Frames from the previous DUT instance are stale — the
        // new DUT shares no TL state / connection / seq counters
        // with the old one, so any buffered frame must be dropped.
        self.unsolicited_frames.clear();
        self.spawn_child_binary(self.mode.binary_name()).await?;
        self.wait_for_ready().await?;
        self.wait_for_roi_complete().await?;

        // Post-respawn ROI was appended during wait_for_roi_complete.
        // Drop it unless the caller explicitly opted in via
        // `preserve_roi=true` (the `TestStep::WaitForRestart` path
        // / test 1.4.1.6 which matches the ROI scan).
        if !preserve_roi {
            self.unsolicited_frames.clear();
        }

        Ok(())
    }

    // ========================================================================
    // Internal helpers
    // ========================================================================

    /// Write one command, recovering from the narrow interval between a
    /// clean DUT exit and receipt of its lifecycle notification.
    ///
    /// The command frame is far below the Unix socket's atomic-write limit.
    /// A disconnect returned by the write therefore means the command was not
    /// accepted. Retrying it against the freshly spawned DUT cannot duplicate
    /// an operation. Only a successful child exit is recoverable: a crash or
    /// non-zero exit remains a hard test failure.
    async fn write_command(&mut self, cmd: &RunnerMessage) -> io::Result<()> {
        let mut retried = false;

        loop {
            self.auto_respawn_if_dead(false).await?;

            let socket = self.state.socket().expect("running state has socket");
            let result = write_msg_async(&socket.stream, cmd).await;

            match result {
                Ok(()) => return Ok(()),
                Err(error) if !retried && is_peer_disconnect(&error) => {
                    let status = self.mark_dead();

                    if !status.is_some_and(|status| status.success()) {
                        return Err(error);
                    }

                    log::warn!(
                        "DUT exited cleanly before its lifecycle notification; respawning and retrying the command"
                    );

                    retried = true;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Reap a child that has already exited without the socket reader seeing
    /// its final lifecycle message. Clean exits are expected around
    /// `A_Restart`; unsuccessful exits remain visible as test errors.
    fn reap_exited_child(&mut self) -> io::Result<()> {
        let status = match &mut self.state {
            LifecycleState::Running { child, .. } | LifecycleState::Exiting { child, .. } => child.try_wait()?,
            LifecycleState::Dead => None,
        };

        let Some(status) = status else {
            return Ok(());
        };

        self.state = LifecycleState::Dead;

        if status.success() {
            log::warn!("DUT exited cleanly before its lifecycle notification; respawning");
            return Ok(());
        }

        Err(io::Error::other(format!("DUT exited unsuccessfully before its lifecycle notification: {status}")))
    }

    fn next_seq(&mut self) -> u32 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        seq
    }

    /// Read messages from the DUT until we see `StepComplete{seq}`.
    /// Frames produced along the way are appended to
    /// `unsolicited_frames`. Returns the number of frames appended
    /// (from the `StepComplete` itself plus any `UnsolicitedFrame`s
    /// that arrived while waiting).
    ///
    /// When an `A_Restart` inject triggers the DUT's restart path,
    /// the DUT first emits `StepComplete` (carrying T_ACK +
    /// restart-response frames) and then `Exiting`. After seeing the
    /// `StepComplete`, we do one extra short poll for a follow-up
    /// message to catch the `Exiting` and drive the lifecycle
    /// transition inline.
    ///
    /// A `StepComplete` that has not arrived within
    /// [`STEP_COMPLETE_TIMEOUT`] fails the step with
    /// [`io::ErrorKind::TimedOut`] and kills the DUT. Its state is
    /// unknown by then, and a late `StepComplete` would otherwise be read
    /// as the reply to the next step; the next step respawns it.
    async fn read_until_step_complete(&mut self, want_seq: u32) -> io::Result<usize> {
        let mut appended = 0;
        let mut got_step_complete = false;

        // One deadline for the whole step rather than one per read, so
        // that log messages and unsolicited frames cannot keep extending
        // the wait.
        let step_deadline = Timer::after(STEP_COMPLETE_TIMEOUT);
        let mut step_deadline = std::pin::pin!(step_deadline);

        loop {
            let socket = match self.state.socket() {
                Some(s) => s,
                None => {
                    return Err(io::Error::new(io::ErrorKind::NotConnected, "child died while awaiting StepComplete"));
                }
            };

            // After StepComplete, poll briefly for a follow-up
            // `Exiting` (the DUT's restart handler writes `Exiting`
            // immediately after releasing the `STEP_SETTLED`
            // barrier, so it lands essentially back-to-back with
            // StepComplete on the socket). 2 ms is enough for the
            // kernel to deliver the follow-up; longer would add
            // dead time to every inject and push the runner's
            // inject cadence past the DUT's 60 ms TL ACK window —
            // triggering spurious retransmissions.
            let read = if got_step_complete {
                let deadline = Timer::after(Duration::from_millis(2));
                let mut deadline = std::pin::pin!(deadline);

                read_before(socket, deadline.as_mut()).await
            } else {
                read_before(socket, step_deadline.as_mut()).await
            };

            let msg = match read {
                Some(r) => r?,
                None if got_step_complete => return Ok(appended),
                None => {
                    self.kill().await;

                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("no StepComplete for step {want_seq} within {STEP_COMPLETE_TIMEOUT:?}"),
                    ));
                }
            };

            match msg {
                Some(DutMessage::StepComplete { seq, frames }) => {
                    if seq != want_seq {
                        log::warn!("StepComplete seq mismatch: got {}, want {}", seq, want_seq);
                    }

                    let n = frames.len();
                    let source = FrameSource::StepReply(seq);
                    self.unsolicited_frames.extend(
                        frames
                            .into_iter()
                            .map(|frame| TaggedFrame { source, message: captured_frame_to_message(frame) }),
                    );
                    appended += n;
                    got_step_complete = true;
                }
                Some(DutMessage::UnsolicitedFrame { frame_seq, frame }) => {
                    self.unsolicited_frames.push_back(TaggedFrame {
                        source: FrameSource::Unsolicited(frame_seq),
                        message: captured_frame_to_message(frame),
                    });
                    appended += 1;
                }
                Some(DutMessage::Log { level, target, message, unix_ms }) => {
                    forward_log(level, target, message, unix_ms);
                }
                Some(DutMessage::Ready) | Some(DutMessage::RoiComplete) => {
                    // Shouldn't happen outside startup; ignore with a warning.
                    log::warn!("Unexpected lifecycle message mid-step");
                }
                Some(DutMessage::Exiting { reason }) => {
                    // The step triggered a restart / power-cycle /
                    // master-reset. Transition to `Exiting`, drain to
                    // EOF, reap the child, and return. The child stays
                    // dead; the next step's `auto_respawn_if_dead`
                    // brings up a fresh DUT, giving the caller a
                    // chance to choose whether post-respawn ROI is
                    // preserved (`WaitForRestart`) or dropped
                    // (default).
                    self.transition_to_exiting(reason);
                    self.drain_to_eof().await;
                    self.mark_dead();

                    return Ok(appended);
                }
                None => {
                    if got_step_complete {
                        // EOF right after StepComplete — the DUT
                        // exited without an explicit `Exiting` (e.g.
                        // a plain-DUT crash or an old-style direct
                        // exit). Same policy as the `Exiting` arm.
                        self.mark_dead();

                        return Ok(appended);
                    }

                    self.mark_dead();

                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "DUT disconnected before StepComplete"));
                }
            }
        }
    }

    /// Interpret an incoming `DutMessage`. Returns the captured frame
    /// (with its source tag) if the message carried one; otherwise
    /// returns `None` after handling it (log forwarding, lifecycle
    /// transitions).
    fn ingest_dut_message(&mut self, msg: DutMessage) -> Option<TaggedFrame> {
        match msg {
            DutMessage::UnsolicitedFrame { frame_seq, frame } => Some(TaggedFrame {
                source: FrameSource::Unsolicited(frame_seq),
                message: captured_frame_to_message(frame),
            }),
            DutMessage::StepComplete { seq, frames } => {
                // Shouldn't happen outside a `step()` context, but be
                // defensive: buffer extras and return the first.
                let source = FrameSource::StepReply(seq);
                let mut iter =
                    frames.into_iter().map(|frame| TaggedFrame { source, message: captured_frame_to_message(frame) });
                let first = iter.next();
                self.unsolicited_frames.extend(iter);
                first
            }
            DutMessage::Log { level, target, message, unix_ms } => {
                forward_log(level, target, message, unix_ms);
                None
            }
            DutMessage::Ready | DutMessage::RoiComplete => None,
            DutMessage::Exiting { reason } => {
                self.transition_to_exiting(reason);
                None
            }
        }
    }

    fn transition_to_exiting(&mut self, reason: ExitReason) {
        if let LifecycleState::Running { child, socket } = std::mem::replace(&mut self.state, LifecycleState::Dead) {
            self.state = LifecycleState::Exiting { child, socket, reason };
        }
    }

    /// Drain the socket until EOF, buffering any frames the DUT
    /// emits on the way out (the restart handler's follow-up log
    /// messages, late retransmits, etc.). Does not respawn.
    async fn drain_to_eof(&mut self) {
        while let Some(socket) = self.state.socket() {
            match socket.read().await {
                Ok(Some(msg)) => {
                    let _ = self.ingest_dut_message(msg);
                }
                Ok(None) => break,
                Err(e) => {
                    log::warn!("Socket error while awaiting EOF: {}", e);
                    break;
                }
            }
        }
    }

    async fn wait_for_exit(&mut self, timeout: Duration) -> io::Result<ExitReason> {
        let deadline = Timer::after(timeout);
        let mut deadline = std::pin::pin!(deadline);
        loop {
            let socket = match self.state.socket() {
                Some(s) => s,
                None => {
                    return Err(io::Error::new(io::ErrorKind::NotConnected, "child not running"));
                }
            };
            match read_before(socket, deadline.as_mut()).await {
                Some(Ok(Some(DutMessage::Exiting { reason }))) => {
                    self.transition_to_exiting(reason);
                    return Ok(reason);
                }
                Some(Ok(Some(other))) => {
                    // Buffer captures, forward logs, etc.
                    let _ = self.ingest_dut_message(other);
                }
                Some(Ok(None)) => {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF before Exiting"));
                }
                Some(Err(e)) => return Err(e),
                None => {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "wait_for_exit timeout"));
                }
            }
        }
    }

    async fn wait_for_ready(&mut self) -> io::Result<()> {
        loop {
            let socket = match self.state.socket() {
                Some(s) => s,
                None => {
                    return Err(io::Error::new(io::ErrorKind::NotConnected, "child not running"));
                }
            };
            match socket.read().await {
                Ok(Some(DutMessage::Ready)) => {
                    log::info!("Child DUT is ready");
                    return Ok(());
                }
                Ok(Some(DutMessage::Log { level, target, message, unix_ms })) => {
                    forward_log(level, target, message, unix_ms)
                }
                Ok(Some(other)) => {
                    log::warn!("Unexpected pre-Ready message: {:?}", other);
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "expected Ready"));
                }
                Ok(None) => {
                    let status = self.mark_dead();
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("child exited before Ready ({status:?})"),
                    ));
                }
                Err(e) => {
                    self.mark_dead();
                    return Err(e);
                }
            }
        }
    }

    /// Read until `RoiComplete` arrives, buffering any
    /// `UnsolicitedFrame`s (ROI telegrams) along the way.
    async fn wait_for_roi_complete(&mut self) -> io::Result<()> {
        loop {
            let socket = match self.state.socket() {
                Some(s) => s,
                None => {
                    return Err(io::Error::new(io::ErrorKind::NotConnected, "child not running"));
                }
            };
            match socket.read().await {
                Ok(Some(DutMessage::RoiComplete)) => return Ok(()),
                Ok(Some(DutMessage::UnsolicitedFrame { frame, .. })) => {
                    // Frames that land during `wait_for_roi_complete`
                    // are by definition the read-on-init scan — even
                    // though they arrive as `UnsolicitedFrame` on the
                    // wire, tag them as `RoiScan` so mismatch
                    // diagnostics can distinguish ROI leakage from
                    // real retransmits.
                    self.unsolicited_frames.push_back(TaggedFrame {
                        source: FrameSource::RoiScan,
                        message: captured_frame_to_message(frame),
                    });
                }
                Ok(Some(DutMessage::Log { level, target, message, unix_ms })) => {
                    forward_log(level, target, message, unix_ms)
                }
                Ok(Some(other)) => {
                    log::warn!("Unexpected message while waiting for RoiComplete: {:?}", other);
                }
                Ok(None) => {
                    self.mark_dead();
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF before RoiComplete"));
                }
                Err(e) => {
                    self.mark_dead();
                    return Err(e);
                }
            }
        }
    }

    fn mark_dead(&mut self) -> Option<std::process::ExitStatus> {
        match std::mem::replace(&mut self.state, LifecycleState::Dead) {
            LifecycleState::Running { mut child, .. } | LifecycleState::Exiting { mut child, .. } => child.wait().ok(),
            LifecycleState::Dead => None,
        }
    }

    fn reap_any_child(&mut self) {
        self.mark_dead();
    }

    // ========================================================================
    // Child spawn
    // ========================================================================

    async fn spawn_child_binary(&mut self, binary_name: &str) -> io::Result<()> {
        let (parent_stream, child_stream) = UnixStream::pair()?;
        parent_stream.set_nonblocking(true)?;

        // The child inherits the SHM fd and its socket fd; clear
        // CLOEXEC on both so they survive exec.
        self.shm.clear_cloexec()?;
        let child_fd = child_stream.as_raw_fd();
        clear_cloexec(child_fd)?;

        let shm_fd_str = self.shm.fd().to_string();
        let sock_fd_str = child_fd.to_string();

        let dut_path = match std::env::current_exe() {
            Ok(runner_path) => {
                // Cargo integration tests live in <profile>/deps, while their
                // automatically built DUT binaries live alongside that directory.
                let runner_dir = runner_path.parent().expect("executable has a parent directory");
                let binary_dir = if runner_dir.file_name().is_some_and(|name| name == "deps") {
                    runner_dir.parent().expect("Cargo deps directory has a profile parent")
                } else {
                    runner_dir
                };
                let dut_path = binary_dir.join(binary_name);

                if !self.binary_age_checked {
                    warn_if_dut_is_older(&runner_path, &dut_path);
                    self.binary_age_checked = true;
                }

                dut_path
            }
            Err(_) => binary_name.into(),
        };

        let mut command = Command::new(&dut_path);
        command.arg("--shm-fd").arg(&shm_fd_str).arg("--socket-fd").arg(&sock_fd_str);
        let child = command
            .spawn()
            .map_err(|e| io::Error::new(e.kind(), format!("failed to spawn {}: {}", dut_path.display(), e)))?;

        drop(child_stream);
        let async_socket = Async::new(parent_stream)?;

        self.state = LifecycleState::Running { child, socket: DutSocket::new(async_socket) };
        Ok(())
    }
}

impl Drop for ChildLifecycle {
    fn drop(&mut self) {
        // Kill any running child so we don't leave orphan processes
        // behind when the runner panics.
        match std::mem::replace(&mut self.state, LifecycleState::Dead) {
            LifecycleState::Running { mut child, .. } | LifecycleState::Exiting { mut child, .. } => {
                let _ = child.kill();
                let _ = child.wait();
            }
            LifecycleState::Dead => {}
        }
    }
}

// ============================================================================
// Helpers
// ============================================================================

fn captured_frame_to_message(frame: CapturedFrame) -> CapturedLinkLayerMessage {
    CapturedLinkLayerMessage { service_type: ServiceType::from(frame.service_type), data: frame.data }
}

fn is_peer_disconnect(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::NotConnected
            | io::ErrorKind::UnexpectedEof
    )
}

fn warn_if_dut_is_older(runner_path: &Path, dut_path: &Path) {
    let Ok(runner_modified) = std::fs::metadata(runner_path).and_then(|metadata| metadata.modified()) else {
        return;
    };
    let Ok(dut_modified) = std::fs::metadata(dut_path).and_then(|metadata| metadata.modified()) else {
        return;
    };

    let Some(warning) = stale_dut_warning(runner_path, runner_modified, dut_path, dut_modified) else {
        return;
    };

    log::warn!("{warning}");
}

fn stale_dut_warning(
    runner_path: &Path,
    runner_modified: SystemTime,
    dut_path: &Path,
    dut_modified: SystemTime,
) -> Option<String> {
    let stale_by = runner_modified.duration_since(dut_modified).ok()?;

    if stale_by <= SAME_BUILD_GRACE {
        return None;
    }

    let profile = runner_path.parent()?.file_name()?.to_str()?;
    let build_command = match profile {
        "debug" => "cargo build -p zweidraehte-conformance --bins".to_owned(),
        "release" => "cargo build -p zweidraehte-conformance --bins --release".to_owned(),
        profile => format!("cargo build -p zweidraehte-conformance --bins --profile {profile}"),
    };

    Some(format!(
        "DUT binary {} is older than runner {}; this run may exercise stale device code. Rebuild it with `{build_command}`",
        dut_path.display(),
        runner_path.display(),
    ))
}

/// Record a DUT log line at the time the DUT logged it, `unix_ms`, on the
/// runner's own time scale: the time of receipt less the record's age. A
/// record can wait in the DUT's queue for a step or more, and stamping it
/// at receipt made a prompt event look up to a second late.
fn forward_log(level: u8, target: String, message: String, unix_ms: u64) {
    let level = match level {
        1 => log::Level::Error,
        2 => log::Level::Warn,
        3 => log::Level::Info,
        4 => log::Level::Debug,
        _ => log::Level::Trace,
    };
    let now_unix_ms =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_millis() as u64);
    let age_ms = now_unix_ms.saturating_sub(unix_ms);
    logger::add_entry(LogEntry { level, target, message, timestamp_ms: logger::elapsed_ms().saturating_sub(age_ms) });
}

fn clear_cloexec(fd: std::os::unix::io::RawFd) -> io::Result<()> {
    use nix::fcntl;
    let flags = fcntl::fcntl(fd, fcntl::FcntlArg::F_GETFD).map_err(io::Error::other)?;
    let mut fd_flags = nix::fcntl::FdFlag::from_bits_truncate(flags);
    fd_flags.remove(nix::fcntl::FdFlag::FD_CLOEXEC);
    fcntl::fcntl(fd, fcntl::FcntlArg::F_SETFD(fd_flags)).map_err(io::Error::other)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_release_dut_names_matching_build_command() {
        let runner_path = Path::new("/workspace/target/release/conformance-eitt");
        let dut_path = Path::new("/workspace/target/release/conformance-dut-systemb");
        let runner_modified = SystemTime::UNIX_EPOCH + SAME_BUILD_GRACE + Duration::from_secs(2);
        let dut_modified = SystemTime::UNIX_EPOCH + Duration::from_secs(1);

        let warning = stale_dut_warning(runner_path, runner_modified, dut_path, dut_modified)
            .expect("older DUT produces warning");

        assert!(warning.contains("this run may exercise stale device code"));
        assert!(warning.contains("`cargo build -p zweidraehte-conformance --bins --release`"));
    }

    #[test]
    fn current_dut_does_not_warn() {
        let runner_path = Path::new("/workspace/target/debug/conformance-runner");
        let dut_path = Path::new("/workspace/target/debug/conformance-dut-system7");
        let modified = SystemTime::UNIX_EPOCH + Duration::from_secs(1);

        assert!(stale_dut_warning(runner_path, modified, dut_path, modified).is_none());
        assert!(stale_dut_warning(runner_path, modified, dut_path, modified + Duration::from_secs(1)).is_none());
        assert!(
            stale_dut_warning(runner_path, modified + SAME_BUILD_GRACE, dut_path, modified).is_none(),
            "link-order differences from one Cargo build are not stale",
        );
    }
}
