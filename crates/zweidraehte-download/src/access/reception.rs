//! Manage the temporary fast-reception window of a slow RF Multi receiver.
//!
//! A device that receives slowly in RF Multi listens for slow frames only
//! while it runs, and hears a tool only while it receives fast. So it is
//! asked to receive fast before a connection to it is opened, and told
//! how long to go on once the connection is closed
//! ([`DeviceManagement::keep_fast_reception`]).
//!
//! [`FastReception`] is that rule, held by whatever opens a device's
//! connections: a task's bounded access, or a procedure that is run
//! without a task.

use super::{AccessErrorKind, Credential, DeviceManagement, RfFrames, RfWay};

/// Fast-reception timeout requested on connection setup, in seconds. Each addressed
/// frame restarts this timer, so it bounds the idle interval before the device
/// resumes slow reception (03_02_05, bidirectional mode).
const WHILE_CONNECTED_SECONDS: u8 = 30;
/// Fast-reception interval requested after disconnect so that the next connection
/// can open. The receiver returns to slow mode when the interval expires.
const AFTER_CONNECTION_SECONDS: u8 = 5;

/// Tracks whether to refresh a slow receiver's fast-reception timer when a
/// connection closes.
#[derive(Debug, Clone, Default)]
pub(crate) struct FastReception {
    /// Whether the device receives slowly in RF Multi.
    receives_slowly: bool,
    /// Credential used to update the receiver's timer when the current connection
    /// closes.
    awake_under: Option<Credential>,
}

impl FastReception {
    pub(crate) fn of(receives_slowly: bool) -> Self {
        Self { receives_slowly, awake_under: None }
    }

    /// Request fast reception before connecting to a slow RF Multi receiver. The
    /// receiver may still be awake from a previous connection. Retry once if the
    /// first request reports [`AccessErrorKind::Unanswered`]. This request is best
    /// effort.
    ///
    /// Return false for a device without slow reception or when the first request
    /// went unanswered, even if the retry succeeds. [`Self::wake_through`] also
    /// selects the frame format on a configurable RF route.
    pub(crate) async fn wake<D: DeviceManagement>(
        &self,
        device: &mut D,
        credential: &Credential,
        way: Option<&RfWay>,
    ) -> bool {
        if !self.receives_slowly {
            return false;
        }

        let way = way.filter(|way| way.wakes_through_the_way());

        if let Some(way) = way {
            way.try_wake_in(device, RfFrames::Fast).await;
        }

        let first = device.keep_fast_reception(WHILE_CONNECTED_SECONDS, credential).await;
        let unanswered = first.is_err_and(|error| error.kind == AccessErrorKind::Unanswered);

        if unanswered {
            if let Some(way) = way {
                way.try_wake_in(device, RfFrames::Slow).await;
            }

            let _ = device.keep_fast_reception(WHILE_CONNECTED_SECONDS, credential).await;
        }

        if let Some(way) = way {
            way.try_wake_in(device, RfFrames::Fast).await;
        }

        !unanswered
    }

    /// A connection opened under `credential`.
    pub(crate) fn opened(&mut self, credential: &Credential) {
        if self.receives_slowly {
            self.awake_under = Some(credential.clone());
        }
    }

    /// Skip the post-disconnect timer update when another connection or a restart
    /// follows immediately. A restart itself enables fast reception temporarily.
    pub(crate) fn keep(&mut self) {
        self.awake_under = None;
    }

    /// After disconnect, request enough fast-reception time for the next connection.
    /// The timer expires on the device even if it misses the request.
    pub(crate) async fn release<D: DeviceManagement>(&mut self, device: &mut D) {
        if let Some(credential) = self.awake_under.take() {
            let _ = device.keep_fast_reception(AFTER_CONNECTION_SECONDS, &credential).await;
        }
    }
}
