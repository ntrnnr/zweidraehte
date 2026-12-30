//! What the A/D converter of a device measured.

/// The sum of several readings of one channel (`A_ADC_Read`, 03/03/07 §3.5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct AnalogReading {
    pub channel: u8,
    /// How many readings are in the sum, at least one.
    pub count: u8,
    pub sum: u16,
}

/// What a channel stands for, where that is laid down.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub enum AnalogMeaning {
    /// In volts. It is a coarse estimate.
    BusVoltage(f64),
    /// The type of what is plugged on to the device.
    PeiType(u8),
}

impl AnalogReading {
    pub fn new(channel: u8, count: u8, sum: u16) -> Self {
        Self { channel, count, sum }
    }

    pub fn mean(&self) -> f64 {
        f64::from(self.sum) / f64::from(self.count.max(1))
    }

    /// What was measured, in a device with this mask.
    ///
    /// Every device that has channels has the bus voltage at the same one (06
    /// §4.6.3). But only for BCU 1 and BCU 2 is it said how many volts a step
    /// is, so that of others is left as it is.
    pub fn meaning(&self, mask_version: u16) -> Option<AnalogMeaning> {
        const BUS_VOLTAGE: u8 = 1;
        const PEI_TYPE: u8 = 4;

        let mean = self.mean();
        // The formulas are for a converter with 8 bits.
        if mean > f64::from(u8::MAX) {
            return None;
        }

        match self.channel {
            // 09/04/01 §3.1.10.1, §4.1.10.1 and §5.1.2.11
            BUS_VOLTAGE if is_bcu(mask_version) => Some(AnalogMeaning::BusVoltage(mean * 0.15)),
            // 03/05/02 §3.14.2, with the fraction dropped
            PEI_TYPE => Some(AnalogMeaning::PeiType(((10.0 * mean + 60.0) / 128.0) as u8)),
            _ => None,
        }
    }
}

/// BCU 1 on TP1 and PL110, and BCU 2, in all their versions.
fn is_bcu(mask_version: u16) -> bool {
    matches!(mask_version >> 4, 0x001 | 0x101 | 0x002)
}
