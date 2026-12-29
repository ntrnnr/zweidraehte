//! The traffic of the operations of this program.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use zweidraehte_client::{BusMedium, Direction};
use zweidraehte_proto::encoding::cemi::CemiMessageCode;

use super::lock;
use super::recording::{Entry, Event, Frame, Recording};

/// Records what goes over the connection of an operation, in the
/// [`Capture`](super::Capture) that it is from.
#[derive(Clone)]
pub struct OwnTraffic {
    pub(super) inbox: Arc<Mutex<Recording>>,
    pub(super) is_recorded: Arc<AtomicBool>,
}

impl OwnTraffic {
    pub fn record(&self, direction: Direction, cemi: &[u8], medium: Option<BusMedium>) {
        // Each request is followed by its confirmation, with the same telegram
        // and whether it got to the bus. One that is never confirmed is
        // missing: it was accepted by the interface, and nobody knows more.
        let is_request = cemi.first() == Some(&CemiMessageCode::LDataReq.into());
        if (direction == Direction::Sent && is_request) || !self.is_recorded.load(Ordering::Relaxed) {
            return;
        }

        // Nobody is woken: a front end that follows the operation looks often
        // enough.
        let event = Event::Frame(Frame::own(cemi, medium));
        lock(&self.inbox).push(Entry { time: SystemTime::now(), event });
    }
}
