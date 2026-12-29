//! What a capture recorded, up to a limit.

use std::collections::VecDeque;
use std::collections::vec_deque::Iter;
use std::sync::Arc;
use std::time::SystemTime;

use zweidraehte_client::{BusError, BusMedium, CaptureMode};
use zweidraehte_dissect::{Decrypter, Dissection, Dissector, Keys, Medium, Opening};

/// One line of a recording.
#[derive(Debug, Clone)]
pub struct Entry {
    /// When it reached this program. The interface had it earlier, and if that
    /// sends the time of each frame along, the delay is taken out as far as it
    /// differs from that of others.
    pub time: SystemTime,
    pub event: Event,
}

#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Event {
    /// The interface is open: from here on nothing should be missing.
    Connected(Source),
    Frame(Frame),
    /// The interface missed frames here, as many as it says.
    FramesLost(Option<u16>),
    /// The connection is lost, and what happens on the bus with it, up to the
    /// next [`Connected`](Self::Connected).
    Disconnected(Arc<BusError>),
}

/// Where the frames after an [`Event::Connected`] come from.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Source {
    /// The interface as the operator knows it.
    pub interface: String,
    pub mode: CaptureMode,
    /// `None` if the interface does not say.
    pub medium: Option<BusMedium>,
}

/// A cEMI message as the interface delivered it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Frame {
    pub octets: Box<[u8]>,
    /// The medium of its [`Source`], whose entry may be gone already. The raw
    /// frames of bus monitor mode cannot be read without it.
    pub medium: Option<BusMedium>,
    /// It is from the connection of an operation of this program, and not from
    /// the interface that is listened to. That may have it as well.
    pub is_own: bool,
}

impl Frame {
    pub fn new(octets: impl Into<Box<[u8]>>, medium: Option<BusMedium>) -> Self {
        Self { octets: octets.into(), medium, is_own: false }
    }

    /// One of an operation of this program.
    pub fn own(octets: impl Into<Box<[u8]>>, medium: Option<BusMedium>) -> Self {
        Self { is_own: true, ..Self::new(octets, medium) }
    }

    pub fn dissect(&self, dissector: Dissector<'_>) -> Dissection {
        dissector.dissect_cemi(&self.octets, self.medium())
    }

    /// Open it if it is the one that comes next for `decrypter`.
    pub(super) fn open(&self, decrypter: &mut Decrypter, keys: &dyn Keys) -> Option<Opening> {
        decrypter.open_cemi(&self.octets, self.medium(), keys)
    }

    fn medium(&self) -> Medium {
        match self.medium {
            Some(BusMedium::Tp1) => Medium::Tp1,
            Some(BusMedium::Pl110) => Medium::Pl110,
            Some(BusMedium::Rf) => Medium::Rf,
            Some(BusMedium::Ip) => Medium::Ip,
            _ => Medium::Unknown,
        }
    }
}

impl Source {
    pub fn new(interface: impl Into<String>, mode: CaptureMode) -> Self {
        Self { interface: interface.into(), mode, medium: None }
    }
}

/// The entries of a capture in the order in which they came. The oldest go once
/// there are more than the limit.
#[derive(Debug, Clone)]
pub struct Recording {
    entries: VecDeque<Entry>,
    limit: usize,
    dropped: u64,
}

impl Recording {
    /// A recording of up to `limit` entries, and of at least one.
    pub fn new(limit: usize) -> Self {
        Self { entries: VecDeque::new(), limit: limit.max(1), dropped: 0 }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// How many entries are gone from the front. The entry at `index` is number
    /// `dropped + index` of the recording, which stays its number when others
    /// go.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    pub fn get(&self, index: usize) -> Option<&Entry> {
        self.entries.get(index)
    }

    pub fn iter(&self) -> Iter<'_, Entry> {
        self.entries.iter()
    }

    /// A copy with only the entries that have these `numbers`, which ascend.
    /// Those that are gone are left out.
    ///
    /// The interface that they came from is among them, as without it nobody
    /// could tell where they are from.
    pub fn only(&self, numbers: impl IntoIterator<Item = u64>) -> Self {
        let mut chosen = Self::new(self.limit);
        let mut next = 0;
        let mut source = None;

        for number in numbers {
            let Some(index) = number.checked_sub(self.dropped).and_then(|index| usize::try_from(index).ok()) else {
                continue;
            };
            let Some(entry) = self.entries.get(index) else { break };

            // The last one before the entry counts, and only once.
            let mut passed_over = self.entries.range(next.min(index)..index);
            source = passed_over.rfind(|entry| matches!(entry.event, Event::Connected(_))).or(source);
            if matches!(entry.event, Event::Connected(_)) {
                source = None;
            }
            chosen.entries.extend(source.take().cloned());
            chosen.entries.push_back(entry.clone());
            next = index + 1;
        }

        chosen
    }

    pub(super) fn limit(&self) -> usize {
        self.limit
    }

    pub(super) fn push(&mut self, entry: Entry) {
        if self.entries.len() == self.limit {
            self.entries.pop_front();
            self.dropped += 1;
        }
        self.entries.push_back(entry);
    }

    /// Add `later`, as if its entries, with those it dropped, had been pushed
    /// one after the other. Both have the same limit.
    pub(super) fn append(&mut self, later: Self) {
        debug_assert_eq!(self.limit, later.limit);

        // Only a full recording drops entries, and a full one leaves no room
        // for those from before.
        if later.dropped > 0 {
            self.dropped += self.entries.len() as u64 + later.dropped;
            self.entries = later.entries;

            return;
        }

        for entry in later.entries {
            self.push(entry);
        }
    }

    /// Everything recorded so far, leaving this one empty.
    pub(super) fn take(&mut self) -> Self {
        std::mem::replace(self, Self::new(self.limit))
    }

    /// Forget all entries, and start to number them anew.
    pub(super) fn clear(&mut self) {
        *self = Self::new(self.limit);
    }
}

impl<'a> IntoIterator for &'a Recording {
    type IntoIter = Iter<'a, Entry>;
    type Item = &'a Entry;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

#[cfg(test)]
mod tests {
    use quickcheck::quickcheck;

    use super::*;

    /// An entry that can be told from others.
    fn entry(number: u16) -> Entry {
        Entry { time: SystemTime::UNIX_EPOCH, event: Event::FramesLost(Some(number)) }
    }

    fn numbers(recording: &Recording) -> Vec<u16> {
        recording
            .iter()
            .map(|entry| match entry.event {
                Event::FramesLost(Some(number)) => number,
                _ => panic!("only numbers were recorded"),
            })
            .collect()
    }

    #[test]
    fn chosen_entries_come_with_their_interface() {
        let connected = |name: &str| Entry {
            time: SystemTime::UNIX_EPOCH,
            event: Event::Connected(Source::new(name, CaptureMode::Telegrams)),
        };
        let mut recording = Recording::new(7);
        for entry in
            [entry(0), entry(1), connected("a"), entry(3), entry(4), connected("b"), connected("c"), entry(7), entry(8)]
        {
            recording.push(entry);
        }

        let shown = |numbers: &[u64]| {
            let chosen = recording.only(numbers.iter().copied());
            let described = chosen.iter().map(|entry| match &entry.event {
                Event::Connected(source) => source.interface.clone(),
                Event::FramesLost(Some(number)) => number.to_string(),
                other => panic!("nothing else was recorded: {other:?}"),
            });

            described.collect::<Vec<_>>().join(" ")
        };
        assert_eq!(shown(&[3, 4, 8]), "a 3 4 c 8");
        assert_eq!(shown(&[2, 3, 7]), "a 3 c 7");
        // The first two are gone, and the last one is not there yet.
        assert_eq!(shown(&[0, 1, 4, 9]), "a 4");
        assert_eq!(shown(&[]), "");
    }

    quickcheck! {
        /// However often the front end looks, it has the last entries under
        /// the numbers they came with.
        fn polling_loses_nothing_but_the_oldest(limit: u8, batches: Vec<u8>) -> bool {
            let limit = usize::from(limit).max(1);
            let (mut inbox, mut shown) = (Recording::new(limit), Recording::new(limit));
            let mut count = 0u16;

            for batch in batches {
                for _ in 0..batch {
                    inbox.push(entry(count));
                    count += 1;
                }
                shown.append(inbox.take());
            }

            let kept = usize::from(count).min(limit) as u16;
            let expected = (count - kept..count).collect::<Vec<_>>();

            numbers(&shown) == expected && shown.dropped() == u64::from(count - kept) && inbox.is_empty()
        }
    }
}
