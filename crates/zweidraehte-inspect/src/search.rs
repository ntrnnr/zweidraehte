//! Which devices there are: at which addresses one answers, and which are in
//! programming mode.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::{ControlFlow, RangeInclusive};

use zweidraehte_download::access::AccessResult;
use zweidraehte_proto::address::IndividualAddress;

use crate::ScanEnd;

/// What a search asks of a bus.
#[allow(async_fn_in_trait)]
pub trait BusSearch {
    /// Look whether a device is at `address`. `None` if nothing answers there.
    ///
    /// # Errors
    ///
    /// The bus cannot be reached, which says nothing about the address.
    async fn probe(&mut self, address: IndividualAddress) -> AccessResult<Option<Presence>>;

    /// Ask once which devices are in programming mode, and call `on_answer` with
    /// the address of each when its answer comes. All devices know this.
    async fn ask_programming_mode(&mut self, on_answer: &mut dyn FnMut(IndividualAddress)) -> AccessResult<()>;

    /// The addresses and serial numbers of the devices in programming mode.
    /// Older devices do not answer to this.
    async fn serials_in_programming_mode(&mut self) -> AccessResult<Vec<(IndividualAddress, [u8; 6])>>;

    /// Leave the bus to others for a moment.
    async fn pause(&mut self);

    /// The addresses at which a device says that it has `serial`. More than one
    /// is a mistake of a manufacturer, and worth to be seen.
    async fn with_serial(&mut self, serial: [u8; 6]) -> AccessResult<Vec<IndividualAddress>>;
}

/// What is at an address.
///
/// Exhaustive by design: whoever searches has to say which it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    /// A device, with its mask version if it said it.
    Device { mask_version: Option<u16> },
    /// The one that searches. Two devices with one address would not be seen.
    Ours,
}

/// A device that is in programming mode, or was during a search.
///
/// Exhaustive by design: this is all that such a device says of itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct InProgrammingMode {
    /// Several can have the same, such as the one they are delivered with.
    pub address: IndividualAddress,
    /// Older devices do not give it.
    pub serial: Option<[u8; 6]>,
    /// Whether it answered the last time. It is still listed if not, as one goes
    /// from device to device and switches the mode on and off.
    pub is_active: bool,
}

/// The devices that searches found. It grows with each of them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Findings {
    pub present: BTreeMap<IndividualAddress, Presence>,
    /// Where nothing answered.
    pub vacant: BTreeSet<IndividualAddress>,
    /// `None` until somebody asked. Each search begins anew.
    pub in_programming_mode: Option<Vec<InProgrammingMode>>,
    /// The serial number that was looked for last, and where it is.
    pub with_serial: Option<([u8; 6], Vec<IndividualAddress>)>,
}

impl Findings {
    /// How many addresses in `range` were asked for.
    pub fn known_in(&self, range: &RangeInclusive<IndividualAddress>) -> usize {
        // A map does not take a range that ends before it starts.
        if range.is_empty() {
            return 0;
        }

        self.present.range(range.clone()).count() + self.vacant.range(range.clone()).count()
    }

    /// Look at each address in `range`. Goes on where an earlier scan ended, and
    /// begins anew once all of them are known.
    ///
    /// An address without a device can cost the whole time that an answer may
    /// take, so `follow` sees what is known after each one, and can end it.
    pub async fn scan(
        &mut self,
        bus: &mut impl BusSearch,
        range: RangeInclusive<IndividualAddress>,
        mut follow: impl FnMut(&Self) -> ControlFlow<()>,
    ) -> ScanEnd {
        let addresses = u16::from_be_bytes(range.start().0)..=u16::from_be_bytes(range.end().0);

        if self.known_in(&range) == addresses.len() {
            self.present.retain(|address, _| !range.contains(address));
            self.vacant.retain(|address| !range.contains(address));
        }

        for address in addresses.map(|address| IndividualAddress(address.to_be_bytes())) {
            if self.present.contains_key(&address) || self.vacant.contains(&address) {
                continue;
            }

            match bus.probe(address).await {
                Ok(Some(presence)) => _ = self.present.insert(address, presence),
                Ok(None) => _ = self.vacant.insert(address),
                Err(error) => return ScanEnd::Lost(error),
            }
            if follow(self).is_break() {
                return ScanEnd::Stopped;
            }
        }

        ScanEnd::Complete
    }

    /// Look for devices in programming mode until `follow` ends it.
    ///
    /// Each round asks only for the addresses. The serial numbers take a second
    /// broadcast that all of these devices answer, so they are asked for only
    /// where a round found somebody new.
    ///
    /// The number of answers tells how many devices share an address, but only
    /// where it is as high as that of the serial numbers. A device can also give
    /// more than one answer, or copies of it can circle between couplers. Their
    /// number is another one each time, and to take that for somebody new would
    /// add a second broadcast, and all of its answers, to every round.
    ///
    /// So two cases are not noticed: a device that takes over a shared address in
    /// the same moment as another leaves it, and one that joins an address where
    /// the answers cannot be counted.
    pub async fn watch_programming_mode(
        &mut self,
        bus: &mut impl BusSearch,
        mut follow: impl FnMut(&Self) -> ControlFlow<()>,
    ) -> ScanEnd {
        /// How many pauses are between two rounds. `follow` can end it after
        /// each.
        const PAUSES: usize = 10;

        self.in_programming_mode = Some(Vec::new());
        // Where the number of answers is not that of the devices.
        let mut uncountable = BTreeSet::new();

        loop {
            let before = active_addresses(self.in_programming_mode.as_deref().unwrap_or_default());
            let mut answered = Vec::new();

            let mut on_answer = |address| {
                // Show it at once, although the serial number is not known yet.
                // Whether a second answer is a second device is known only then.
                let is_first = !answered.contains(&address);
                answered.push(address);

                if is_first && !before.contains(&address) {
                    let listed = self.in_programming_mode.get_or_insert_default();
                    listed.push(InProgrammingMode { address, serial: None, is_active: true });
                    listed.sort_unstable();
                    // Whether to end it is asked again right after the round.
                    let _ = follow(self);
                }
            };
            if let Err(error) = bus.ask_programming_mode(&mut on_answer).await {
                return ScanEnd::Lost(error);
            }

            // Of several with one address, only the serial number says which one
            // is gone.
            let is_new = answered.iter().any(|address| {
                !before.contains(address)
                    || !uncountable.contains(address) && count(&answered, *address) != count(&before, *address)
            });
            let known = self.in_programming_mode.take().unwrap_or_default();
            let with_serial = if is_new {
                match bus.serials_in_programming_mode().await {
                    Ok(serials) => serials,
                    Err(error) => {
                        self.in_programming_mode = Some(known);
                        return ScanEnd::Lost(error);
                    }
                }
            } else {
                let active = known.iter().filter(|device| device.is_active);
                active.filter_map(|device| Some((device.address, device.serial?))).collect()
            };
            // One that is gone must not come back with its known serial number.
            let with_serial =
                with_serial.into_iter().filter(|(address, _)| is_new || answered.contains(address)).collect();
            let merged = merge_programming_mode(known, answered.clone(), with_serial);

            if is_new {
                let with_serial: Vec<_> = merged.iter().copied().filter(|device| device.serial.is_some()).collect();
                let with_serial = active_addresses(&with_serial);
                let is_uncountable =
                    |address: &IndividualAddress| count(&answered, *address) != count(&with_serial, *address);
                uncountable = answered.iter().copied().filter(is_uncountable).collect();
            }
            self.in_programming_mode = Some(merged);

            for _ in 0..PAUSES {
                if follow(self).is_break() {
                    return ScanEnd::Stopped;
                }
                bus.pause().await;
            }
        }
    }
}

fn active_addresses(devices: &[InProgrammingMode]) -> Vec<IndividualAddress> {
    devices.iter().filter(|device| device.is_active).map(|device| device.address).collect()
}

fn count(addresses: &[IndividualAddress], address: IndividualAddress) -> usize {
    addresses.iter().filter(|other| **other == address).count()
}

/// Put together the answers to the two ways to ask for devices in programming
/// mode, and those of `known` that are not among them any more.
pub(crate) fn merge_programming_mode(
    known: Vec<InProgrammingMode>,
    addresses: Vec<IndividualAddress>,
    with_serial: Vec<(IndividualAddress, [u8; 6])>,
) -> Vec<InProgrammingMode> {
    let with_serial = with_serial.into_iter();
    let mut found: Vec<_> = with_serial
        .map(|(address, serial)| InProgrammingMode { address, serial: Some(serial), is_active: true })
        .collect();
    // A repeated telegram has the same serial number.
    found.sort_unstable();
    found.dedup();

    // One device gives both answers, so only what is left over is another one.
    let mut answered = active_addresses(&found);
    for address in addresses {
        match answered.iter().position(|other| *other == address) {
            Some(index) => _ = answered.swap_remove(index),
            None => found.push(InProgrammingMode { address, serial: None, is_active: true }),
        }
    }

    // Without a serial number, one at the same address is taken for the same.
    let active = found.len();
    for device in known {
        let is_same = |other: &InProgrammingMode| match device.serial {
            Some(_) => other.serial == device.serial,
            None => other.address == device.address,
        };
        if !found[..active].iter().any(is_same) {
            found.push(InProgrammingMode { is_active: false, ..device });
        }
    }
    found.sort_unstable();
    found.dedup();

    found
}
