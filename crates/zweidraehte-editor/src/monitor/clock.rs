//! When a frame was on the bus, by the clock of the interface.
//!
//! The time at which a frame reaches this program has the delays of USB or of
//! the network in it, which differ from frame to frame. An interface can send
//! the count of a free-running counter along (additional information 06h,
//! 03/06/03 §4.1.4.3.3). It says how much time was between two frames, and not
//! what time it was. So the times of arrival tell the latter, and the counter
//! the former.
//!
//! The short timestamp (04h) is left out on purpose. The length of its tick
//! would have to be measured, as an interface cannot say it, and it starts again
//! after 2^16 ticks, which can be half a second. Two interfaces that send it on
//! TP1 were compared with the arrival: the delays differ by some 3 ms at
//! most, once it is considered that one interface counts at the start of a frame
//! and the other at its end. That is not worth a guess.

use std::time::{Duration, SystemTime};

use zweidraehte_client::connector::BusMedium;
use zweidraehte_proto::encoding::cemi::{AdditionalInfoIter, AdditionalInfoType, CemiMessageCode};

/// The counter of one connection to an interface.
pub(super) struct InterfaceClock {
    /// Nanoseconds.
    tick: u32,
    /// How long an octet is on the bus.
    octet: Duration,
    /// The frame before: its count, and the time it was given.
    last: Option<(u32, SystemTime)>,
}

impl InterfaceClock {
    /// How far the time by the counter may be behind the arrival, beside the
    /// time that the frame itself takes. Two clocks drift apart by some
    /// milliseconds a minute at worst, and a frame is not on its way for this
    /// long unless the connection stalled.
    const MAX_DELAY: Duration = Duration::from_millis(100);

    /// A clock whose ticks take `tick` nanoseconds, of an interface to `medium`.
    /// The interface has none that can be used if the former is unknown.
    pub fn new(tick: Option<u32>, medium: Option<BusMedium>) -> Option<Self> {
        let octet = match medium {
            // 12 bits at 1200 bit/s (03/02/03 §4.1.7.1).
            Some(BusMedium::Pl110) => Duration::from_millis(10),
            // On TP1, 13 bits at 9600 bit/s with those between two octets
            // (03/02/02 §2.3.1). The others are faster, so it is enough for them.
            _ => Duration::from_nanos(13 * 1_000_000_000 / 9_600),
        };

        tick.filter(|&tick| tick > 0).map(|tick| Self { tick, octet, last: None })
    }

    /// The time of a cEMI message that arrived at `arrival`.
    pub fn time_of(&mut self, message: &[u8], arrival: SystemTime) -> SystemTime {
        let Some(count) = count_of(message) else { return arrival };

        // A frame cannot be sent after it arrived: the ones before took longer
        // than this one, and it is the better measure. One that is far behind
        // tells that the clocks drifted, or that one of them was set.
        let time = self
            .last
            .and_then(|last| self.time_after(last, count, arrival))
            .filter(|&time| arrival.duration_since(time).is_ok_and(|delay| delay <= self.max_delay(message)))
            .unwrap_or(arrival);
        self.last = Some((count, time));

        time
    }

    /// How far the time of `message` may be behind its arrival.
    ///
    /// An interface may count at the start of a frame (03/06/03 §4.1.4.3.3), and
    /// can pass it on only after its end. A long one is on the bus for longer
    /// than [`Self::MAX_DELAY`] alone.
    fn max_delay(&self, message: &[u8]) -> Duration {
        // A cEMI message is as long as its frame, give or take an octet.
        let frame = message.len().saturating_sub(2 + message.get(1).map_or(0, |&length| usize::from(length)));

        // A length that does not fit the medium cannot come from it, but a
        // broken message must not cause an overflow.
        Self::MAX_DELAY + self.octet.saturating_mul(u32::try_from(frame).unwrap_or(u32::MAX))
    }

    /// The time at `count`, given an earlier one. `None` if this computer's
    /// clock was set back meanwhile.
    fn time_after(
        &self,
        (last_count, last_time): (u32, SystemTime),
        count: u32,
        arrival: SystemTime,
    ) -> Option<SystemTime> {
        let elapsed = arrival.duration_since(last_time).ok()?.as_nanos();
        let tick = u128::from(self.tick);
        let since_last = u128::from(count.wrapping_sub(last_count)) * tick;

        // The counter starts again after 2^32 ticks, which can be minutes. The
        // time of arrival says how often it did, to the nearest whole number.
        let period = (1u128 << 32) * tick;
        let overflows = (elapsed + period / 2).saturating_sub(since_last) / period;

        let nanoseconds = u64::try_from(since_last + overflows * period).ok()?;
        last_time.checked_add(Duration::from_nanos(nanoseconds))
    }
}

/// The count that the interface sent along with a message from the bus.
fn count_of(message: &[u8]) -> Option<u32> {
    use CemiMessageCode as Code;

    let [code, length, rest @ ..] = message else { return None };
    // Local management has no additional information.
    if !matches!(
        Code::from(*code),
        Code::LDataInd | Code::LDataCon | Code::LPollDataCon | Code::LRawInd | Code::LRawCon | Code::LBusmonInd
    ) {
        return None;
    }

    AdditionalInfoIter::new(rest.get(..usize::from(*length))?)
        .find(|info| info.info_type == AdditionalInfoType::ExtendedTimestamp)
        .and_then(|info| info.data.try_into().ok())
        .map(u32::from_be_bytes)
}

#[cfg(test)]
mod tests {
    use quickcheck::quickcheck;

    use super::*;

    const MICROSECOND: Option<u32> = Some(1000);

    fn acknowledgement(count: u32) -> Vec<u8> {
        frame(count, &[0xCC])
    }

    /// `octets` in bus monitor mode.
    fn frame(count: u32, octets: &[u8]) -> Vec<u8> {
        [&[0x2B, 0x09, 0x03, 0x01, 0x00, 0x06, 0x04][..], &count.to_be_bytes(), octets].concat()
    }

    fn at(microseconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000) + Duration::from_micros(microseconds)
    }

    /// The times given to frames with these counts and times of arrival.
    fn times<const N: usize>(tick: Option<u32>, frames: [(u32, u64); N]) -> [SystemTime; N] {
        let mut clock = InterfaceClock::new(tick, Some(BusMedium::Tp1)).expect("the ticks have a length");

        frames.map(|(count, arrival)| clock.time_of(&acknowledgement(count), at(arrival)))
    }

    #[test]
    fn the_counter_takes_out_the_delays() {
        let times = times(MICROSECOND, [(500, 1_000), (20_500, 28_000), (22_600, 28_100)]);

        assert_eq!(times, [at(1_000), at(21_000), at(23_100)]);
    }

    /// The first frame was late, which shows only when the next one is not.
    #[test]
    fn no_frame_is_later_than_its_arrival() {
        let times = times(MICROSECOND, [(0, 9_000), (20_000, 21_000), (40_000, 45_000)]);

        assert_eq!(times, [at(9_000), at(21_000), at(41_000)]);
    }

    #[test]
    fn the_counter_can_overflow_between_two_frames() {
        // Once by a little, and twice in a night without traffic.
        let period = 1 << 32;
        let times = times(MICROSECOND, [(u32::MAX, 0), (999, 1_500), (1_999, 2 * period + 3_000)]);

        assert_eq!(times, [at(0), at(1_000), at(2 * period + 2_000)]);
    }

    #[test]
    fn clocks_that_went_apart_are_set_again() {
        let times = times(MICROSECOND, [(0, 0), (1_000_000, 1_102_000), (1_001_000, 1_104_000)]);

        assert_eq!(times, [at(0), at(1_102_000), at(1_103_000)]);
    }

    /// The interface counts at the start of a frame, and passes it on at its end.
    #[test]
    fn a_frame_may_arrive_as_late_as_it_is_long() {
        // 200 octets take 271 ms on TP1, and 23 octets 230 ms on PL110.
        for (medium, len, duration) in [(BusMedium::Tp1, 200, 270_834), (BusMedium::Pl110, 23, 230_000)] {
            let time_of_second = |octets: &[u8]| {
                let mut clock = InterfaceClock::new(MICROSECOND, Some(medium)).expect("the ticks have a length");
                clock.time_of(&acknowledgement(0), at(2_000));

                clock.time_of(&frame(50_000, octets), at(50_000 + duration + 5_000))
            };

            assert_eq!(time_of_second(&vec![0x55; len]), at(52_000));
            // A short one that is as late tells that the clocks went apart.
            assert_eq!(time_of_second(&[0xCC]), at(50_000 + duration + 5_000));
        }
    }

    #[test]
    fn a_computer_whose_clock_was_set_back_goes_on() {
        let times = times(MICROSECOND, [(0, 5_000_000), (1_000, 2_000), (2_000, 4_000)]);

        assert_eq!(times, [at(5_000_000), at(2_000), at(3_000)]);
    }

    #[test]
    fn without_a_counter_it_is_the_time_of_arrival() {
        let mut clock = InterfaceClock::new(MICROSECOND, Some(BusMedium::Tp1)).expect("the ticks have a length");

        // The short timestamp, whose ticks have no known length; none at all;
        // a property with the same octets; one that is cut off.
        for message in [
            &[0x2B, 0x04, 0x04, 0x02, 0x12, 0x34, 0xCC][..],
            &[0x29, 0x00, 0xBC, 0xE0, 0x11, 0x05, 0x0A, 0x03, 0x01, 0x00, 0x81],
            &[0xFB, 0x06, 0x06, 0x04, 0x00, 0x00, 0x00, 0x01],
            &[0x2B, 0x06, 0x06, 0x04, 0x00],
            &[],
        ] {
            assert_eq!(count_of(message), None);
            assert_eq!(clock.time_of(message, at(7)), at(7));
        }

        assert!(InterfaceClock::new(None, None).is_none());
        assert!(InterfaceClock::new(Some(0), None).is_none());
    }

    quickcheck! {
        /// Whatever an interface sends, a time is close to the arrival, and never
        /// after it.
        fn a_time_is_shortly_before_the_arrival(tick: u32, frames: Vec<(u32, u64)>) -> bool {
            let Some(mut clock) = InterfaceClock::new(Some(tick), None) else { return tick == 0 };

            frames.into_iter().all(|(count, arrival)| {
                let arrival = at(arrival >> 12);
                let message = acknowledgement(count);
                let time = clock.time_of(&message, arrival);

                arrival.duration_since(time).is_ok_and(|delay| delay <= clock.max_delay(&message))
            })
        }
    }
}
