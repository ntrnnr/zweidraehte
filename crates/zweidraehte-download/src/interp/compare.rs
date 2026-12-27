//! Comparisons of memory and properties with expected data or a range.

use zweidraehte_ets_files::schema::{LdCtrlCompareMem, LdCtrlCompareProp, LdCtrlCompareRelMem};

use super::memory::{memory_space, relative_location};
use super::property::{Range, range, selector};
use super::{ExecutionErrorKind, Failure, Outcome, ProcedureRun};
use crate::access::{DeviceManagement, MemorySpace};
use crate::location::{AddressSpace, ResourceLocation};
use zweidraehte_proto::pdt::PropertyDataType;

/// The common attributes of the comparison controls.
struct Comparison<'a> {
    inline: Option<&'a str>,
    mask: Option<&'a str>,
    range: Option<&'a str>,
    invert: bool,
    retry_interval: u16,
    /// Seconds.
    time_out: u16,
    /// Whether this comparison may reuse a cached read of the same range.
    allow_cached: bool,
}

/// Comparison to apply to the bytes read from the device.
enum Check {
    /// Equal masked bytes.
    Equal { expected: Vec<u8>, mask: Vec<u8> },
    /// A number within inclusive bounds.
    Within { bounds: Bounds, number: Number },
}

impl Check {
    fn holds(&self, live: &[u8], invert: bool) -> bool {
        let holds = match self {
            Self::Equal { expected, mask } => {
                expected.iter().zip(mask).zip(live).all(|((want, valid), have)| want & valid == have & valid)
                    && live.len() >= expected.len()
            }
            Self::Within { bounds, number } => bounds.hold(number.of(live)),
        };

        holds != invert
    }
}

/// How the bytes a range comparison read make a number. This is the
/// resource's to say and not the range's: a range marked signed still
/// takes an unsigned property with its highest bit set for a large
/// number, as tools do. A version or a count would otherwise fall below
/// every lower bound once it reaches half its width.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Number {
    /// The least significant octet comes first: memory of a program whose
    /// parameters are little-endian. Properties are always big-endian.
    little_endian: bool,
    /// The highest bit is a sign: a property of a signed integer type.
    /// Memory has no type and is never taken as signed.
    signed: bool,
}

impl Number {
    /// Memory of the device `context` runs against.
    fn of_memory<D: DeviceManagement>(context: &ProcedureRun<'_, '_, D>) -> Self {
        Self { little_endian: context.target.session.memory_little_endian, signed: false }
    }

    /// A property of type `pdt`.
    fn of_property(pdt: PropertyDataType) -> Self {
        Self { little_endian: false, signed: pdt.is_signed_integer() }
    }

    /// Interpret `bytes` as a big-endian integer, retaining its low 64 bits.
    fn of(self, bytes: &[u8]) -> i64 {
        let most_significant = if self.little_endian { bytes.last() } else { bytes.first() };

        let negative = self.signed && most_significant.is_some_and(|octet| octet & 0x80 != 0);

        let extension: i64 = if negative { -1 } else { 0 };

        let shift_in = |value: i64, octet: &u8| (value << 8) | i64::from(*octet);

        if self.little_endian {
            bytes.iter().rev().fold(extension, shift_in)
        } else {
            bytes.iter().fold(extension, shift_in)
        }
    }
}

/// The inclusive bounds of a range. An unsigned range holds its bounds and
/// compares the number as 64 unsigned bits, so a negative number lies
/// above every bound it could have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Bounds {
    minimum: i64,
    maximum: i64,
    unsigned: bool,
}

impl Bounds {
    fn hold(self, value: i64) -> bool {
        if self.unsigned {
            // The same bits read without a sign, bounds and value alike.
            let unsigned = |number: i64| number as u64;
            unsigned(self.minimum) <= unsigned(value) && unsigned(value) <= unsigned(self.maximum)
        } else {
            self.minimum <= value && value <= self.maximum
        }
    }
}

/// Parse `[min,max]`, `(min,max)` and mixed forms with an optional `s` or
/// `u` suffix (signed by default). Open ends are unbounded.
fn parse_range(text: &str) -> Outcome<Bounds> {
    let invalid = || Failure::invalid(format!("range {text}"));

    let (text, unsigned) = match text.strip_suffix('u') {
        Some(rest) => (rest, true),
        None => (text.strip_suffix('s').unwrap_or(text), false),
    };

    let open = text.chars().next().ok_or_else(invalid)?;
    let close = text.chars().last().ok_or_else(invalid)?;
    let (low, high) = text.get(1..text.len() - 1).and_then(|inner| inner.split_once(',')).ok_or_else(invalid)?;

    // An unsigned bound is kept as its 64 bits, as the number is.
    let bound = |text: &str, default: i64| -> Outcome<i64> {
        if text.is_empty() {
            Ok(default)
        } else if unsigned {
            text.parse::<u64>().map(|bound| bound as i64).map_err(|_| invalid())
        } else {
            text.parse().map_err(|_| invalid())
        }
    };

    let (floor, ceiling) = if unsigned { (0, u64::MAX as i64) } else { (i64::MIN, i64::MAX) };

    let mut minimum = bound(low, floor)?;
    let mut maximum = bound(high, ceiling)?;

    match open {
        '[' => {}
        '(' if !low.is_empty() => minimum = minimum.wrapping_add(1),
        '(' => {}
        _ => return Err(invalid()),
    }

    match close {
        ']' => {}
        ')' if !high.is_empty() => maximum = maximum.wrapping_sub(1),
        ')' => {}
        _ => return Err(invalid()),
    }

    Ok(Bounds { minimum, maximum, unsigned })
}

/// The most octets an error lists. A longer comparison is one of whole memory
/// ranges, where only the place of the first difference helps.
const OCTETS_LISTED: usize = 16;

/// Say what a failed comparison looked at, what it expected and what it read.
fn mismatch(location: &ResourceLocation, check: &Check, comparison: &Comparison<'_>, live: &[u8]) -> String {
    let place = place(location);

    let expected = match check {
        // A range is quoted as the program writes it.
        Check::Within { .. } => format!("a number in {}", comparison.range.unwrap_or_default()),
        Check::Equal { expected, mask } if expected.len() > OCTETS_LISTED => {
            let differs = |(index, want): (usize, &u8)| {
                live.get(index).is_none_or(|have| want & mask[index] != have & mask[index]).then_some(index)
            };

            return match expected.iter().enumerate().find_map(differs) {
                Some(offset) if !comparison.invert => {
                    format!("{place}: {} octets compared, the device's differ from octet {offset} on", expected.len(),)
                }
                _ => format!("{place}: the device holds the {} octets it must not hold", expected.len()),
            };
        }
        Check::Equal { expected, mask } if mask.iter().all(|valid| *valid == 0xFF) => hex(expected),
        Check::Equal { expected, mask } => format!("{} under the mask {}", hex(expected), hex(mask)),
    };

    let expected = if comparison.invert { format!("anything but {expected}") } else { expected };

    format!("{place}: expected {expected}, the device holds {}", hex(live))
}

/// The place of a comparison in words.
fn place(location: &ResourceLocation) -> String {
    let (object, property, start) = (location.object(), location.property_id(), location.start());

    match location.space() {
        AddressSpace::SystemProperty | AddressSpace::AppProperty => format!("property {property} of object {object}"),
        AddressSpace::Property => format!("property {property} of object type {object}"),
        AddressSpace::RelativeMemory => format!("memory of object {object} at offset {start}"),
        AddressSpace::RelativeMemoryByObjectType => format!("memory of object type {object} at offset {start}"),
        _ => format!("memory at {start:04X}h"),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|octet| format!("{octet:02X}")).collect()
}

/// The check a comparison makes, or `None` when it compares nothing.
/// `number` says how the bytes of a range comparison make a number.
fn check(
    comparison: &Comparison<'_>,
    selected: Option<super::memory::Selected>,
    number: Number,
) -> Outcome<Option<Check>> {
    if let Some(range) = comparison.range {
        let bounds = parse_range(range)?;

        return Ok(Some(Check::Within { bounds, number }));
    }

    let Some((expected, image_mask)) = selected else { return Ok(None) };

    let mut mask = image_mask.unwrap_or_else(|| vec![0xFF; expected.len()]);

    // A compare mask narrows only the octets it covers; octets beyond a
    // shorter (or empty) mask stay compared.
    if let Some(compare_mask) = comparison.mask {
        let compare_mask = super::inline(compare_mask)?;

        for (valid, narrowed) in mask.iter_mut().zip(&compare_mask) {
            *valid &= narrowed;
        }
    }

    if mask.iter().all(|valid| *valid == 0) {
        return Ok(None);
    }

    Ok(Some(Check::Equal { expected, mask }))
}

impl<D: DeviceManagement> ProcedureRun<'_, '_, D> {
    /// Read until the check holds or the time-out passes.
    ///
    /// Every read is remembered under the range it covers, for a later
    /// comparison of the same range that allows a cached value: a procedure
    /// that tests one property against several values asks the device once.
    /// Only a few reads are kept, and a cached value that does not hold is not
    /// trusted a second time.
    // What is kept is what the device sent. A comparison that narrows the same
    // range by another mask therefore sees all of it. Other tools keep one
    // value per range and narrow it in place by every comparison's mask, so a
    // later comparison with a wider mask sees zeros where an earlier mask cut
    // bits away. That is deliberately not done here: the device's octets are
    // the truth a comparison is about.
    async fn poll<F>(
        &mut self,
        check: &Check,
        comparison: &Comparison<'_>,
        (location, size): (ResourceLocation, u32),
        mut read: F,
    ) -> Outcome
    where
        D: DeviceManagement,
        F: AsyncFnMut(&mut ProcedureRun<'_, '_, D>) -> Outcome<Vec<u8>>,
    {
        let limit = u32::from(comparison.time_out) * 1000;
        let mut waited = 0;
        let mut allow_cached = comparison.allow_cached;

        loop {
            let kept = self.compared.iter().position(|(at, length, _)| *at == location && *length == size);

            let live = match kept {
                Some(kept) if allow_cached => self.compared[kept].2.clone(),
                _ => {
                    let live = read(self).await?;

                    if let Some(kept) = kept {
                        self.compared.remove(kept);
                    }

                    if self.compared.len() >= super::COMPARED_KEPT {
                        self.compared.remove(0);
                    }

                    self.compared.push((location, size, live.clone()));

                    live
                }
            };

            allow_cached = false;

            if self.comparisons_hold || check.holds(&live, comparison.invert) {
                return Ok(());
            }

            // Only the delays count as waited time, so a comparison without a
            // retry interval stops after one read.
            // TODO: with a time-out but no retry interval, other tools poll
            // without pause until the time-out has passed, reads included.
            // That needs a clock the device access does not have; no known
            // program asks for it.
            if comparison.retry_interval == 0 || waited >= limit {
                return Err(Failure::new(
                    ExecutionErrorKind::CompareMismatch,
                    mismatch(&location, check, comparison, &live),
                ));
            }

            self.target.device.delay(u32::from(comparison.retry_interval)).await;
            waited += u32::from(comparison.retry_interval);
        }
    }

    pub(super) async fn compare_mem(&mut self, control: &LdCtrlCompareMem) -> Outcome {
        let space = memory_space(control.address_space.as_deref())?;

        let image_space = match space {
            MemorySpace::Standard => AddressSpace::StandardMemory,
            MemorySpace::User => AddressSpace::UserMemory,
            MemorySpace::LcSlave => AddressSpace::LcSlaveMemory,
            MemorySpace::LcFilter => AddressSpace::LcFilterMemory,
        };

        let comparison = attributes(
            control.inline_data.as_deref(),
            control.mask.as_deref(),
            control.range.as_deref(),
            control.invert,
            control.retry_interval,
            control.time_out,
            control.allow_cached_value,
        );
        let location = ResourceLocation::memory(image_space, control.address);
        let selected = self.select_data(&location, control.size, comparison.inline)?;

        let number = Number::of_memory(self);

        let Some(check) = check(&comparison, selected, number)? else { return Ok(()) };

        let (address, size) = (control.address, control.size);
        self.poll(&check, &comparison, (location, size), async move |run: &mut ProcedureRun<'_, '_, D>| {
            Ok(run.target.read_memory(space, address, size).await?)
        })
        .await
    }

    pub(super) async fn compare_rel_mem(&mut self, control: &LdCtrlCompareRelMem) -> Outcome {
        let object = selector(control.obj_idx, control.obj_type, control.occurrence)?;
        let comparison = attributes(
            control.inline_data.as_deref(),
            control.mask.as_deref(),
            control.range.as_deref(),
            control.invert,
            control.retry_interval,
            control.time_out,
            control.allow_cached_value,
        );
        let location = relative_location(object, control.offset);
        let selected = self.select_data(&location, control.size, comparison.inline)?;

        let number = Number::of_memory(self);

        let Some(check) = check(&comparison, selected, number)? else { return Ok(()) };

        // The object's memory is read where its table reference says it
        // lies, as a relative image load reads it.
        // TODO: split a read that crosses 10000h, as relative writes do.
        let address = self.relative_address(object, control.offset).await?;
        let space = self.relative_space(address);
        let size = control.size;
        self.poll(&check, &comparison, (location, size), async move |run: &mut ProcedureRun<'_, '_, D>| {
            Ok(run.target.read_memory(space, address, size).await?)
        })
        .await
    }

    pub(super) async fn compare_prop(&mut self, control: &LdCtrlCompareProp) -> Outcome {
        let object = selector(control.obj_idx, control.obj_type, control.occurrence)?;
        let pid = control.prop_id;
        let start = control.start_element.unwrap_or(1);
        let count = control.count.unwrap_or(1);
        let comparison = attributes(
            control.inline_data.as_deref(),
            control.mask.as_deref(),
            control.range.as_deref(),
            control.invert,
            control.retry_interval,
            control.time_out,
            control.allow_cached_value,
        );

        // The element count is two bytes; elements have the property's type.
        // A range needs the type in either case, for the sign of its number.
        // TODO: for the element count a tool asks the type only once it has
        // the count; the order shows where the device has to describe the
        // property first, which no product is known to need.
        let pdt =
            if start != 0 || comparison.range.is_some() { Some(self.target.pdt(object, pid).await?) } else { None };

        let width = match pdt {
            Some(pdt) if start != 0 => pdt.element_size(false),
            _ => 2,
        };

        let number = pdt.map(Number::of_property).unwrap_or_default();
        let Range { location, size } = range(object, pid, start, count, width);

        // A property the image holds bounds what is compared: the size is
        // clamped to the image segment's end and only the elements that cover
        // it are read, whatever `Count` says.
        let first_app = u16::from(self.target.profile.first_app_object_index());
        let size = self.image.find_either_view(&location, first_app).map_or(size, |(index, view)| {
            let segment = self.image.get(index).expect("found segments exist");
            let end = segment.location().start() + segment.data().len() as u32;
            end.saturating_sub(view.start()).min(size)
        });

        let count = if start == 0 || width == 0 {
            count
        } else {
            u16::try_from(size.div_ceil(u32::from(width))).unwrap_or(count).clamp(1, count.max(1))
        };

        let inline = comparison.inline.map(super::inline).transpose()?;
        let selected = self.property_data(&location, size, inline);

        let Some(check) = check(&comparison, selected, number)? else { return Ok(()) };

        self.poll(&check, &comparison, (location, size), async move |run: &mut ProcedureRun<'_, '_, D>| {
            run.target.read_elements(object, pid, start, count, width).await
        })
        .await
    }
}

fn attributes<'a>(
    inline: Option<&'a str>,
    mask: Option<&'a str>,
    range: Option<&'a str>,
    invert: Option<bool>,
    retry_interval: Option<u16>,
    time_out: Option<u16>,
    allow_cached: Option<bool>,
) -> Comparison<'a> {
    Comparison {
        inline,
        mask,
        range,
        invert: invert.unwrap_or(false),
        retry_interval: retry_interval.unwrap_or(0),
        time_out: time_out.unwrap_or(0),
        allow_cached: allow_cached.unwrap_or(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNSIGNED: Number = Number { little_endian: false, signed: false };
    const SIGNED: Number = Number { little_endian: false, signed: true };

    fn within(text: &str, number: Number, bytes: &[u8]) -> bool {
        parse_range(text).expect("a range").hold(number.of(bytes))
    }

    fn equal(expected: &[u8], mask: &[u8]) -> Check {
        Check::Equal { expected: expected.to_vec(), mask: mask.to_vec() }
    }

    #[test]
    fn a_mismatch_says_what_was_expected_and_read() {
        let plain = || attributes(None, None, None, None, None, None, None);
        let hardware = ResourceLocation::system_property(0, 78, 0);
        let memory = ResourceLocation::standard_memory(0x0104);

        assert_eq!(
            mismatch(&hardware, &equal(&[0x04, 0x25], &[0xFF; 2]), &plain(), &[0x04, 0x20]),
            "property 78 of object 0: expected 0425, the device holds 0420",
        );
        assert_eq!(
            mismatch(&memory, &equal(&[0x01], &[0x0F]), &plain(), &[0x32]),
            "memory at 0104h: expected 01 under the mask 0F, the device holds 32",
        );

        let inverted = attributes(None, None, None, Some(true), None, None, None);
        assert_eq!(
            mismatch(&memory, &equal(&[0xFF], &[0xFF]), &inverted, &[0xFF]),
            "memory at 0104h: expected anything but FF, the device holds FF",
        );

        let ranged = attributes(None, None, Some("[1,3]"), None, None, None, None);
        let within = Check::Within { bounds: parse_range("[1,3]").expect("a range"), number: UNSIGNED };
        assert_eq!(
            mismatch(&memory, &within, &ranged, &[4]),
            "memory at 0104h: expected a number in [1,3], the device holds 04",
        );

        // A long range is not listed. What the mask leaves out is no difference.
        let mut live = [0; 40];
        live[3] = 1;
        live[20] = 1;
        let mut mask = [0xFF; 40];
        mask[3] = 0;
        assert_eq!(
            mismatch(&memory, &equal(&[0; 40], &mask), &plain(), &live),
            "memory at 0104h: 40 octets compared, the device's differ from octet 20 on",
        );
    }

    #[test]
    fn ranges_parse_bounds_and_brackets() {
        assert!(within("[1,3]", UNSIGNED, &[3]) && !within("[1,3]", UNSIGNED, &[4]));
        assert!(!within("(1,3)", UNSIGNED, &[3]) && within("(1,3)", UNSIGNED, &[2]));
        assert!(!within("(1,3)", UNSIGNED, &[1]) && within("[1,3)", UNSIGNED, &[1]));
        assert!(within("[200,]u", UNSIGNED, &[0xC8]));
        assert!(within("[-3,-1]", SIGNED, &[0xFE]) && within("[-3,-1]s", SIGNED, &[0xFE]));
        assert!(parse_range("1,3").is_err());
        assert!(parse_range("[1;3]").is_err());

        // An unsigned range has no negative bound.
        assert!(parse_range("[-1,3]u").is_err());
    }

    #[test]
    fn the_resource_and_not_the_range_says_whether_a_number_is_negative() {
        // An unsigned resource with its highest bit set is a large number
        // under a range that is signed by default: a two-octet version of
        // 8000h is at least 16, not below every bound.
        assert!(within("[16,]", UNSIGNED, &[0x80, 0x00]));
        assert!(!within("[,0]", UNSIGNED, &[0xFF]));

        // A signed property is negative there.
        assert!(within("[,0]", SIGNED, &[0xFF]));
        assert!(!within("[16,]", SIGNED, &[0x80, 0x00]));

        // An unsigned range reads a negative number as the 64 bits it is.
        assert!(!within("[,200]u", SIGNED, &[0xFF]));
        assert!(within("[200,]u", SIGNED, &[0xFF]));
    }

    #[test]
    fn only_the_signed_integer_types_make_a_property_signed() {
        let signed = |name| Number::of_property(PropertyDataType::from_name(name).expect("a type")).signed;

        assert!(signed("PDT_CHAR") && signed("PDT_INT") && signed("PDT_LONG"));
        assert!(!signed("PDT_UNSIGNED_CHAR") && !signed("PDT_UNSIGNED_INT") && !signed("PDT_UNSIGNED_LONG"));
        assert!(!signed("PDT_VERSION") && !signed("PDT_GENERIC_02") && !signed("PDT_KNX_FLOAT"));
    }

    #[test]
    fn memory_is_read_in_the_byte_order_of_the_programs_parameters() {
        let little = Number { little_endian: true, signed: false };

        assert_eq!(UNSIGNED.of(&[0x12, 0x34]), 0x1234);
        assert_eq!(little.of(&[0x12, 0x34]), 0x3412);
        assert!(within("[13330,13330]", little, &[0x12, 0x34]));

        // The sign is that of the most significant octet, wherever it lies.
        assert_eq!(Number { little_endian: true, signed: true }.of(&[0x00, 0x80]), -32768);
        assert_eq!(SIGNED.of(&[0x00, 0x80]), 0x80);
    }
}
