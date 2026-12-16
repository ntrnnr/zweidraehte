//! Busy gating for persistence: software BUSY acknowledges and the
//! chip-autonomous busy-mode rendezvous.
//!
//! TP1 demands an acknowledge ~1.7 ms after a frame ends, but a flash
//! erase/write takes tens of milliseconds — and on some platforms
//! (RP2040 with XIP disabled, single-bank STM32 flash) it stalls the
//! whole executor, so no Rust code runs at all while the storage
//! backend writes. Following the classic System-B reference behaviour,
//! the device answers addressed frames with a BUSY acknowledge for the
//! duration; the sender's link layer retries (`busy_retry_count`, PID
//! 52) until the device acknowledges normally again. Two cooperating
//! mechanisms implement this:
//!
//! 1. **Software busy flag** ([`TpUartLinkLayerBuilder::with_busy_flag`](super::TpUartLinkLayerBuilder::with_busy_flag)):
//!    a shared `AtomicBool` the storage task sets around a save. The
//!    TPUART task checks it at the ACK decision point and answers
//!    `U_BUSY_INF` instead of `U_ACK_INF`. This covers saves performed
//!    while the executor still schedules the link-layer task.
//! 2. **Chip busy mode** ([`ChipBusyRequest`]): before a save that
//!    stalls the executor, the storage task round-trips through the
//!    TPUART task to put the transceiver itself into busy mode
//!    ([`ChipType::busy_mode_commands`](super::chip::ChipType::busy_mode_commands)).
//!    The chip then answers BUSY autonomously while no code runs;
//!    afterwards a second round-trip leaves busy mode.
//!
//! The rendezvous sequence in the storage task (see `BusyGate` in
//! `embedded-common`):
//!
//! ```text
//! flag.store(true)                          // software gate up
//! chip_busy.request(Activate).await         // chip armed, TPUART task confirmed
//! storage.save(...)                         // executor may fully stall
//! chip_busy.request(Deactivate).await       // chip back to normal
//! flag.store(false)
//! ```
//!
//! The `Activate` confirmation is the storage task's guarantee that the
//! command byte left for the chip *before* the stall begins.

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;

/// Request from the storage task to the TPUART task to enter or leave
/// the transceiver's autonomous busy mode.
///
/// Sent through a [`ChipBusyChannel`], whose confirmation means the UART
/// command was written. Wire the channel with
/// [`TpUartLinkLayerBuilder::with_chip_busy_channel`](super::TpUartLinkLayerBuilder::with_chip_busy_channel).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ChipBusyRequest {
    /// Send the chip's activate-busy-mode command. The reply means the
    /// byte was handed to the UART — safe to stall the executor.
    Activate,
    /// Send the chip's reset-busy-mode command, resuming normal
    /// acknowledges.
    Deactivate,
}

/// The rendezvous between the storage task and the TPUART task for
/// [`ChipBusyRequest`]s.
///
/// The storage task calls [`request`](Self::request) and waits; the
/// TPUART task takes the request in its event loop, writes the chip
/// command and confirms it. Both sides hold a `&'static` reference, so
/// the channel is a `static` in the firmware. It uses a critical-section
/// mutex because the two tasks may run on different executors.
///
/// The confirmation echoes the request it answers. A requester whose
/// future is dropped after the TPUART task took its request leaves a
/// confirmation behind that arrives later; the next requester skips any
/// confirmation for the other command, so it cannot mistake a late
/// `Activate` for its own `Deactivate`. A late confirmation for the same
/// command is accepted: the chip is then in the mode asked for, and the
/// pending request only writes the command again.
pub struct ChipBusyChannel {
    request: Signal<CriticalSectionRawMutex, ChipBusyRequest>,
    confirmed: Signal<CriticalSectionRawMutex, ChipBusyRequest>,
}

impl ChipBusyChannel {
    /// Create an idle channel, usable in a `static`.
    pub const fn new() -> Self {
        Self { request: Signal::new(), confirmed: Signal::new() }
    }

    /// Ask the TPUART task to send `request` to the chip, and wait until
    /// the command byte was handed to the UART.
    pub async fn request(&self, request: ChipBusyRequest) {
        self.confirmed.reset();
        self.request.signal(request);
        while self.confirmed.wait().await != request {}
    }

    /// Wait for the next request (TPUART task side).
    pub(super) async fn next_request(&self) -> ChipBusyRequest {
        self.request.wait().await
    }

    /// Confirm that the command for `request` was written (TPUART task side).
    pub(super) fn confirm(&self, request: ChipBusyRequest) {
        self.confirmed.signal(request);
    }
}

impl Default for ChipBusyChannel {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use core::cell::Cell;
    use embassy_futures::{block_on, join::join, yield_now};

    /// A requester waits for the confirmation of its own command. A late
    /// confirmation of the other command, left by a requester whose future
    /// was dropped, does not release it.
    #[test]
    fn a_request_waits_for_the_confirmation_of_its_own_command() {
        let channel = ChipBusyChannel::new();
        let released = Cell::new(false);

        block_on(join(
            async {
                channel.request(ChipBusyRequest::Deactivate).await;
                released.set(true);
            },
            async {
                channel.confirm(ChipBusyRequest::Activate);
                yield_now().await;
                assert!(!released.get(), "a late `Activate` does not confirm a `Deactivate`");

                let request = channel.next_request().await;
                assert_eq!(request, ChipBusyRequest::Deactivate);
                channel.confirm(request);
            },
        ));
        assert!(released.get());
    }
}
