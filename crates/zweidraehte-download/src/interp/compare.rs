//! Comparisons of memory and properties with expected data or a range.

use zweidraehte_ets_files::schema::{LdCtrlCompareMem, LdCtrlCompareProp, LdCtrlCompareRelMem};

use super::memory::{memory_space, relative_location, relative_space, select_data};
use super::property::{Range, property_data, range, selector};
use super::{Context, ExecutionErrorKind, Failure, Outcome};
use crate::access::{DeviceManagement, MemorySpace};
use crate::location::{AddressSpace, ResourceLocation};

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
    Within { minimum: i128, maximum: i128, signed: bool },
}

impl Check {
    fn holds(&self, live: &[u8], invert: bool) -> bool {
        let holds = match self {
            Self::Equal { expected, mask } => {
                expected.iter().zip(mask).zip(live).all(|((want, valid), have)| want & valid == have & valid)
                    && live.len() >= expected.len()
            }
            Self::Within { minimum, maximum, signed } => {
                let value = number(live, *signed);
                *minimum <= value && value <= *maximum
            }
        };

        holds != invert
    }
}

/// A big-endian number, sign-extended when `signed`.
// TODO: memory in little-endian tool byte order, and sign extension by the
// property's type rather than the range suffix.
fn number(bytes: &[u8], signed: bool) -> i128 {
    let unsigned = bytes.iter().fold(0u128, |value, byte| (value << 8) | u128::from(*byte));

    if signed && !bytes.is_empty() && bytes[0] & 0x80 != 0 {
        unsigned as i128 - (1i128 << (8 * bytes.len()))
    } else {
        unsigned as i128
    }
}

/// Parse `[min,max]`, `(min,max)` and mixed forms with an optional `s` or
/// `u` suffix (signed by default). Open ends are unbounded.
fn parse_range(text: &str, width: usize) -> Outcome<Check> {
    let invalid = || Failure::invalid(format!("range {text}"));

    let (text, signed) = match text.strip_suffix('u') {
        Some(rest) => (rest, false),
        None => (text.strip_suffix('s').unwrap_or(text), true),
    };

    let open = text.chars().next().ok_or_else(invalid)?;
    let close = text.chars().last().ok_or_else(invalid)?;
    let (low, high) = text.get(1..text.len() - 1).and_then(|inner| inner.split_once(',')).ok_or_else(invalid)?;
    let bits = 8 * width as u32;

    let (floor, ceiling) =
        if signed { (-(1i128 << (bits - 1)), (1i128 << (bits - 1)) - 1) } else { (0, (1i128 << bits) - 1) };

    let bound = |text: &str, default: i128| -> Outcome<i128> {
        if text.is_empty() { Ok(default) } else { text.parse().map_err(|_| invalid()) }
    };
    let mut minimum = bound(low, floor)?;
    let mut maximum = bound(high, ceiling)?;

    match open {
        '[' => {}
        '(' if !low.is_empty() => minimum += 1,
        '(' => {}
        _ => return Err(invalid()),
    }

    match close {
        ']' => {}
        ')' if !high.is_empty() => maximum -= 1,
        ')' => {}
        _ => return Err(invalid()),
    }

    Ok(Check::Within { minimum, maximum, signed })
}

/// The check a comparison makes, or `None` when it compares nothing.
fn check(comparison: &Comparison<'_>, selected: Option<super::memory::Selected>, size: u32) -> Outcome<Option<Check>> {
    if let Some(range) = comparison.range {
        return parse_range(range, size as usize).map(Some);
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

/// Read until the check holds or the time-out passes.
///
/// Every read is remembered under the range it covers, for a later
/// comparison of the same range that allows a cached value: a procedure
/// that tests one property against several values asks the device once.
/// Only a few reads are kept, and a cached value that does not hold is not
/// trusted a second time.
// TODO: what is kept is what the device sent. A comparison that narrows
// the same range by another mask therefore sees all of it; whether the
// first comparison's mask should stick to the kept value is not settled.
async fn poll<D, F>(
    context: &mut Context<'_, '_, D>,
    check: &Check,
    comparison: &Comparison<'_>,
    (location, size): (ResourceLocation, u32),
    mut read: F,
) -> Outcome
where
    D: DeviceManagement,
    F: AsyncFnMut(&mut Context<'_, '_, D>) -> Outcome<Vec<u8>>,
{
    let limit = u32::from(comparison.time_out) * 1000;
    let mut waited = 0;
    let mut allow_cached = comparison.allow_cached;

    loop {
        let kept = context.compared.iter().position(|(at, length, _)| *at == location && *length == size);

        let live = match kept {
            Some(kept) if allow_cached => context.compared[kept].2.clone(),
            _ => {
                let live = read(context).await?;

                if let Some(kept) = kept {
                    context.compared.remove(kept);
                }

                if context.compared.len() >= super::COMPARED_KEPT {
                    context.compared.remove(0);
                }

                context.compared.push((location, size, live.clone()));

                live
            }
        };

        allow_cached = false;

        if check.holds(&live, comparison.invert) {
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
                "the device holds other data than the comparison expects",
            ));
        }

        context.target.device.delay(u32::from(comparison.retry_interval)).await;
        waited += u32::from(comparison.retry_interval);
    }
}

pub(super) async fn compare_mem<D: DeviceManagement>(
    context: &mut Context<'_, '_, D>,
    control: &LdCtrlCompareMem,
) -> Outcome {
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
    let selected = select_data(context, &location, control.size, comparison.inline)?;

    let Some(check) = check(&comparison, selected, control.size)? else { return Ok(()) };

    let (address, size) = (control.address, control.size);
    poll(context, &check, &comparison, (location, size), async move |context: &mut Context<'_, '_, D>| {
        Ok(context.target.read_memory(space, address, size).await?)
    })
    .await
}

pub(super) async fn compare_rel_mem<D: DeviceManagement>(
    context: &mut Context<'_, '_, D>,
    control: &LdCtrlCompareRelMem,
) -> Outcome {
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
    let selected = select_data(context, &location, control.size, comparison.inline)?;

    let Some(check) = check(&comparison, selected, control.size)? else { return Ok(()) };

    // The object's memory is read where its table reference says it
    // lies, as a relative image load reads it.
    // TODO: split a read that crosses 10000h, as relative writes do.
    let address = context.relative_address(object, control.offset).await?;
    let space = relative_space(context, address);
    let size = control.size;
    poll(context, &check, &comparison, (location, size), async move |context: &mut Context<'_, '_, D>| {
        Ok(context.target.read_memory(space, address, size).await?)
    })
    .await
}

pub(super) async fn compare_prop<D: DeviceManagement>(
    context: &mut Context<'_, '_, D>,
    control: &LdCtrlCompareProp,
) -> Outcome {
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
    let width = if start == 0 { 2 } else { context.target.pdt(object, pid).await?.element_size(false) };

    let Range { location, size } = range(object, pid, start, count, width);

    // A property the image holds bounds what is compared: the size is
    // clamped to the image segment's end and only the elements that cover
    // it are read, whatever `Count` says.
    let first_app = u16::from(context.target.profile.first_app_object_index());
    let size = context.image.find_either_view(&location, first_app).map_or(size, |(index, view)| {
        let segment = context.image.get(index).expect("found segments exist");
        let end = segment.location().start() + segment.data().len() as u32;
        end.saturating_sub(view.start()).min(size)
    });

    let count = if start == 0 || width == 0 {
        count
    } else {
        u16::try_from(size.div_ceil(u32::from(width))).unwrap_or(count).clamp(1, count.max(1))
    };

    let inline = comparison.inline.map(super::inline).transpose()?;
    let selected = property_data(context, &location, size, inline);

    let Some(check) = check(&comparison, selected, size)? else { return Ok(()) };

    poll(context, &check, &comparison, (location, size), async move |context: &mut Context<'_, '_, D>| {
        context.target.read_elements(object, pid, start, count, width).await
    })
    .await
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

    #[test]
    fn ranges_parse_bounds_brackets_and_signedness() {
        let within = |text: &str, bytes: &[u8]| parse_range(text, bytes.len()).unwrap().holds(bytes, false);

        assert!(within("[1,3]", &[3]) && !within("[1,3]", &[4]));
        assert!(!within("(1,3)", &[3]) && within("(1,3)", &[2]));
        assert!(within("[,0]", &[0xFF]), "signed by default: FF is -1");
        assert!(!within("[,0]u", &[0xFF]));
        assert!(within("[200,]u", &[0xC8]));
        assert!(parse_range("1,3", 1).is_err());
    }
}
