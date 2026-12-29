//! What was in the secured telegrams of a recording.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use zweidraehte_dissect::{Decrypter, Keys, Opening};

use super::recording::{Event, Recording};

/// The telegrams of a [`Recording`], opened in the order in which they came.
///
/// The result is kept for each, since a telegram may need those before it and a
/// list shows them in any order. It is only in memory: a decrypted load has the
/// keys of the installation in it.
#[derive(Default)]
pub struct Openings {
    decrypter: Decrypter,
    /// For our own frames. The interface that is listened to may deliver the
    /// same ones, and one of the two would look like a replay of the other.
    own_decrypter: Decrypter,
    /// One for each entry from `first` on.
    openings: VecDeque<Option<Opening>>,
    /// The number of the first entry, which goes on when others are dropped.
    first: u64,
}

impl Openings {
    /// Start again from the first entry, as for other keys or another
    /// recording.
    pub fn restart(&mut self) {
        *self = Self::default();
    }

    /// Open what `recording` has beyond the last call, for about `limit` at the
    /// most, so that a window goes on being drawn. It is one entry in any case. Returns whether everything is
    /// opened.
    ///
    /// The keys have to be the same in all calls up to a
    /// [`restart`](Self::restart).
    pub fn follow(&mut self, recording: &Recording, keys: &dyn Keys, limit: Duration) -> bool {
        // What the recording dropped is of no use here either.
        let dropped = recording.dropped();
        while self.first < dropped && self.openings.pop_front().is_some() {
            self.first += 1;
        }
        self.first = self.first.max(dropped);

        // The clock is looked at after each, as one that no key fits takes an
        // attempt with every key of the installation.
        let start = Instant::now();
        loop {
            let index = (self.first - dropped) as usize + self.openings.len();
            let Some(entry) = recording.get(index) else { return true };

            self.openings.push_back(match &entry.event {
                Event::Frame(frame) => {
                    let decrypter = if frame.is_own { &mut self.own_decrypter } else { &mut self.decrypter };

                    frame.open(decrypter, keys)
                }
                _ => None,
            });

            if start.elapsed() >= limit {
                return false;
            }
        }
    }

    /// Whether entry `number` had its turn.
    pub fn has_reached(&self, number: u64) -> bool {
        number < self.first + self.openings.len() as u64
    }

    /// What was found out about entry `number`.
    pub fn get(&self, number: u64) -> Option<&Opening> {
        let index = usize::try_from(number.checked_sub(self.first)?).ok()?;

        self.openings.get(index)?.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use zweidraehte_client::IndividualAddress;
    use zweidraehte_dissect::Dissector;
    use zweidraehte_ets_files::keyring::{Keyring, KeyringDevice};

    use super::*;
    use crate::monitor::{Entry, Frame, KeyRing};

    const ANY_TIME: Duration = Duration::MAX;

    /// `A_PropertyValue_Write`, `S-A_Sync_Req` and `S-A_Sync_Res` of 03/03/07
    /// annex C.1, as `L_Data.ind`.
    const FRAMES: [&str; 3] = [
        "29003C60FF67FF002203F1900000000000046767242A2308CA76A11774214EE4CF5D94909F743D050D8FC168",
        "29003C60FF67FF001843F192000000000001000000000000C1CF4506F09BD79FAB55",
        "29003C60FF00FF671843F193AAAAAAAAAAA99C023AD25E146470693E638D5B70CAC4",
    ];

    fn keys() -> KeyRing {
        let tool_key = std::array::from_fn(|index| index as u8);
        let device = KeyringDevice::new(IndividualAddress([0xFF, 0x00])).with_tool_key(tool_key);
        let file = Keyring::new("bench".into(), "test".into(), "2026-01-01T00:00:00Z".into());

        KeyRing::from(&file.with_devices(vec![device]))
    }

    fn record(recording: &mut Recording, frame: &str) {
        let digits: Vec<_> = frame.chars().map(|digit| digit.to_digit(16).expect("a digit") as u8).collect();
        let octets: Vec<u8> = digits.chunks(2).map(|pair| pair[0] << 4 | pair[1]).collect();

        recording.push(Entry { time: SystemTime::UNIX_EPOCH, event: Event::Frame(Frame::new(octets, None)) });
    }

    /// What was in entry `number`, by the octets that are not in its frame.
    fn is_decrypted(recording: &Recording, openings: &Openings, number: u64) -> bool {
        let entry = recording.get((number - recording.dropped()) as usize).expect("it is recorded");
        let Event::Frame(frame) = &entry.event else { panic!("only frames were recorded") };

        frame.dissect(Dissector::default().with_opening(openings.get(number))).sources.len() == 2
    }

    #[test]
    fn a_key_that_comes_later_opens_what_is_recorded() {
        let mut recording = Recording::new(10);
        FRAMES.iter().for_each(|frame| record(&mut recording, frame));
        recording.push(Entry { time: SystemTime::UNIX_EPOCH, event: Event::FramesLost(None) });

        let mut openings = Openings::default();
        assert!(openings.follow(&recording, &(), ANY_TIME));
        assert!((0..3).all(|number| !is_decrypted(&recording, &openings, number)));

        openings.restart();
        assert!(!openings.has_reached(0));
        assert!(openings.follow(&recording, &keys(), ANY_TIME));
        assert!((0..3).all(|number| is_decrypted(&recording, &openings, number)));
        assert!(openings.has_reached(3) && !openings.has_reached(4));
        assert_eq!(openings.get(3), None);
    }

    /// The numbers stay right when the recording drops its oldest entries,
    /// those that were opened and those that were not.
    #[test]
    fn openings_go_with_their_entries() {
        let mut recording = Recording::new(3);
        let mut openings = Openings::default();
        let keys = keys();

        FRAMES.iter().for_each(|frame| record(&mut recording, frame));
        assert!(openings.follow(&recording, &keys, ANY_TIME));

        // The request is dropped, and it was seen before.
        record(&mut recording, FRAMES[0]);
        record(&mut recording, FRAMES[2]);
        assert!(openings.follow(&recording, &keys, ANY_TIME));
        assert_eq!(openings.get(0), None);
        assert!((2..5).all(|number| is_decrypted(&recording, &openings, number)));

        // More than there is room for came in between.
        for _ in 0..7 {
            record(&mut recording, FRAMES[0]);
        }
        assert!(openings.follow(&recording, &keys, ANY_TIME));
        assert_eq!((recording.dropped(), openings.has_reached(11), openings.has_reached(12)), (9, true, false));
        assert!((9..12).all(|number| is_decrypted(&recording, &openings, number)));
    }

    #[test]
    fn a_long_recording_is_opened_in_steps() {
        let count = 5;
        let mut recording = Recording::new(count);
        (0..count).for_each(|_| record(&mut recording, FRAMES[0]));

        let (mut openings, keys) = (Openings::default(), keys());
        let mut steps = 1;
        while !openings.follow(&recording, &keys, Duration::ZERO) {
            steps += 1;
        }

        assert_eq!(steps, count + 1, "the last one finds that there is nothing more");
        assert!(is_decrypted(&recording, &openings, count as u64 - 1));
    }

    /// A bus monitor on another interface has the frames of our own operation
    /// as well, each a little later. Neither is a replay of the other.
    #[test]
    fn our_own_frames_and_captured_ones_are_opened_apart() {
        // The request is only among the captured ones.
        let mut captured = Recording::new(10);
        FRAMES.iter().for_each(|frame| record(&mut captured, frame));
        let mut last = captured.get(2).expect("it is recorded").clone();
        if let Event::Frame(frame) = &mut last.event {
            frame.is_own = true;
        }
        captured.push(last);

        let mut openings = Openings::default();
        assert!(openings.follow(&captured, &keys(), ANY_TIME));
        assert!(is_decrypted(&captured, &openings, 2));
        assert!(!is_decrypted(&captured, &openings, 3), "our own connection never saw the request");
    }
}
