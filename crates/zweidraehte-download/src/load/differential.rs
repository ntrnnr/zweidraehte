//! Differential download records and their reuse in a later partial load.
//!
//! A mask with a download stamp keeps, per interface object below its
//! first application object, a memory control block table (PID 27): one
//! row per memory segment, with the segment's size, whether the device
//! protects it by a checksum, and that checksum. A download that loads
//! parameters records two things about the device it leaves:
//!
//! - the *stamp*: for each such object whose table the download wrote
//!   completely, each row's protection and checksum;
//! - the *image*: the bytes the download put into the protected segments.
//!
//! Before a partial download, read back the stamp. If all protected-segment
//! checksums still match, the recorded image can supply the baseline for the next
//! download.
//!
//! - bytes equal to the recorded ones are no longer the image's to write,
//!   in runs long enough to be worth a write of their own;
//! - a load state machine none of whose segments has a byte left to write
//!   is not touched at all: its controls leave the procedure.
// TODO: reset a device whose stamp does not match where its product asks
// for that.

use zweidraehte_ets_files::schema::LoadControl;

use crate::access::{DeviceManagement, ObjectSelector};
use crate::image::{Image, Segment};
use crate::location::{ImageRange, ResourceLocation};
use crate::procedure::Procedure;

/// The memory control block table of an interface object.
const MCB_TABLE: u16 = 27;
/// The octets of one of its rows: the segment's size (four octets), its
/// flags (bit 0 set: not checksum protected), one octet, the checksum (two).
const ROW: usize = 8;
/// The interface objects before this index never carry a stamped table.
const FIRST_STAMPED_OBJECT: u8 = 3;

/// The stamp and the image one download recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DifferentialRecord {
    pub stamp: DownloadStamp,
    pub image: Image,
}

/// The protected segments' checksums, by interface object.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DownloadStamp {
    pub objects: Vec<ObjectStamp>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectStamp {
    pub object_index: u8,
    pub segments: Vec<SegmentStamp>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentStamp {
    /// Whether the device protects the segment by a checksum.
    pub protected: bool,
    /// Recorded checksum for a protected segment. Ignore this field for unprotected
    /// segments.
    pub checksum: u16,
}

/// One row of a memory control block table.
struct Row {
    size: u32,
    stamp: SegmentStamp,
}

fn rows(table: &[u8]) -> Vec<Row> {
    table
        .chunks_exact(ROW)
        .map(|row| Row {
            size: u32::from_be_bytes([row[0], row[1], row[2], row[3]]),
            stamp: SegmentStamp { protected: row[4] & 1 == 0, checksum: u16::from_be_bytes([row[6], row[7]]) },
        })
        .collect()
}

impl ObjectStamp {
    /// Whether `other`, read from a device, shows the same segments: the
    /// same protection, and the same checksum where one protects.
    fn holds(&self, other: &[SegmentStamp]) -> bool {
        self.segments.len() == other.len()
            && self.segments.iter().zip(other).all(|(recorded, read)| {
                recorded.protected == read.protected && (!recorded.protected || recorded.checksum == read.checksum)
            })
    }
}

/// Whether the device still holds what `stamp` was recorded for. A device
/// that refuses a table, or reports another number of rows, does not.
pub(crate) async fn verify<D: DeviceManagement>(device: &mut D, stamp: &DownloadStamp) -> bool {
    for object in &stamp.objects {
        let Ok(count) = u16::try_from(object.segments.len()) else { return false };

        let selector = ObjectSelector::Index(u16::from(object.object_index));

        let Ok(table) = device.read_property(selector, MCB_TABLE, 1, count, ROW as u16).await else {
            return false;
        };

        if table.len() != object.segments.len() * ROW {
            return false;
        }

        let read: Vec<SegmentStamp> = rows(&table).into_iter().map(|row| row.stamp).collect();

        if !object.holds(&read) {
            return false;
        }
    }

    true
}

// ================================================================================
// Leaving out what the device holds
// ================================================================================

/// The shortest run of equal bytes inside a segment that is left out: a
/// shorter one costs less to write along than to write around. One frame
/// of `max_apdu` carries seven octets less than that of data, and no run
/// needs to be longer than 31.
pub(super) fn shortest_skipped_run(max_apdu: u16) -> u32 {
    u32::from(max_apdu.saturating_sub(7)).min(31)
}

impl Image {
    /// Remove bytes already present in `recorded` from the pending image and return
    /// the number omitted.
    ///
    /// A matching run starts where both images own a byte and agree on it. Undefined
    /// bytes in the pending image can extend an existing run. Omit a run at the
    /// start of a segment, at the end of the overlap, or when it reaches `shortest`
    /// bytes.
    pub(super) fn leave_out_recorded(&mut self, recorded: &Image, shortest: u32) -> u32 {
        let mut left_out = 0;

        for held in recorded.iter() {
            let held_owned = |at: usize| held.mask().is_none_or(|mask| mask[at] != 0);
            let mut at = 0;

            while at < held.data().len() {
                // Only a byte the record owns completely starts a comparison.
                let found = match held.mask().is_none_or(|mask| mask[at] == 0xFF) {
                    true => self.find(&held.location().offset(at as i64)),
                    false => None,
                };

                let Some(segment) = found.and_then(|index| self.get_mut(index)) else {
                    at += 1;

                    continue;
                };

                let mut inside = (held.location().start() + at as u32 - segment.location().start()) as usize;
                let shared = (held.data().len() - at).min(segment.data().len() - inside);
                let mut run = 0;

                for _ in 0..shared {
                    let unowned = segment.mask().is_some_and(|mask| mask[inside] == 0);
                    let differs = unowned || !held_owned(at) || segment.data()[inside] != held.data()[at];

                    if differs && unowned && run != 0 {
                        run += 1;
                    } else if differs {
                        if run != 0 && (inside == run || run as u32 >= shortest) {
                            left_out += disown(segment, inside - run, run);
                        }

                        run = 0;
                    } else {
                        run += 1;
                    }

                    at += 1;
                    inside += 1;
                }

                if run != 0 {
                    left_out += disown(segment, inside - run, run);
                }
            }
        }

        left_out
    }
}

/// Mark `length` bytes of `segment` from `start` as not the image's, and
/// return how many of them were.
fn disown(segment: &mut Segment, start: usize, length: usize) -> u32 {
    if segment.mask().is_none() {
        let owned = vec![0xFF; segment.data().len()];
        segment.set_mask(Some(owned)).expect("the mask is as long as the data");
    }

    let mask = segment.mask_mut().expect("the mask was just set");
    let mut disowned = 0;

    for owned in &mut mask[start..start + length] {
        if *owned != 0 {
            *owned = 0;
            disowned += 1;
        }
    }

    disowned
}

impl Procedure {
    /// `self` without the controls of every load state machine `image`
    /// has nothing left to write for.
    ///
    /// A machine has something to write where a segment the self
    /// allocates for it still owns a byte: an absolute segment's range in
    /// memory, or the machine's relative memory. A machine with one such
    /// segment keeps all its controls.
    pub(super) fn without_unchanged_machines(&self, image: &Image) -> Procedure {
        let owns = |segment: &Segment, from: usize, to: usize| {
            segment.mask().is_none_or(|mask| mask[from..to].iter().any(|owned| *owned != 0))
        };

        let mut unchanged = std::collections::BTreeSet::new();
        let mut changed = std::collections::BTreeSet::new();

        for control in self.controls() {
            let absolute = match (control.as_record(), control.transformed_from()) {
                (Some(LoadControl::LdCtrlAbsSegment(segment)), _)
                | (_, Some(LoadControl::LdCtrlAbsSegment(segment))) => Some(segment),
                _ => None,
            };

            let (machine, writes) = if let Some(absolute) = absolute {
                let Some(machine) = absolute.lsm_idx else { continue };

                let start = u32::from(absolute.address);
                let end = start + u32::from(absolute.size);

                let range = ImageRange::new(ResourceLocation::standard_memory(start), u32::from(absolute.size));
                let writes = image.iter().filter(|segment| segment.range().overlaps(&range)).any(|segment| {
                    let first = segment.location().start();
                    let from = start.saturating_sub(first) as usize;
                    let to = segment.data().len() - (first + segment.size()).saturating_sub(end) as usize;
                    owns(segment, from, to.max(from))
                });
                (machine, writes)
            } else if let Some(LoadControl::LdCtrlRelSegment(relative)) = control.as_record() {
                let Some(machine) = relative.lsm_idx else { continue };

                // The machine's last segment in the image decides.
                let writes = image
                    .iter()
                    .filter(|segment| {
                        segment.location().space() == crate::AddressSpace::RelativeMemory
                            && segment.location().object() == u16::from(machine)
                    })
                    .last()
                    .is_some_and(|segment| owns(segment, 0, segment.data().len()));
                (machine, writes)
            } else {
                continue;
            };

            if writes {
                changed.insert(machine)
            } else {
                unchanged.insert(machine)
            };
        }

        unchanged.retain(|machine| !changed.contains(machine));

        if unchanged.is_empty() {
            return self.clone();
        }

        let kept = self.controls().iter().filter(|control| {
            // The machine a control works on; a property write counts for the
            // properties that describe a machine's memory.
            let machine = match control.as_record() {
                Some(LoadControl::LdCtrlAbsSegment(record)) => record.lsm_idx,
                Some(LoadControl::LdCtrlRelSegment(record)) => record.lsm_idx,
                Some(LoadControl::LdCtrlTaskCtrl1(record)) => record.lsm_idx,
                Some(LoadControl::LdCtrlTaskCtrl2(record)) => record.lsm_idx,
                Some(LoadControl::LdCtrlTaskPtr(record)) => record.lsm_idx,
                Some(LoadControl::LdCtrlTaskSegment(record)) => record.lsm_idx,
                Some(LoadControl::LdCtrlLoad(record)) => record.lsm_idx,
                Some(LoadControl::LdCtrlUnload(record)) => record.lsm_idx,
                Some(LoadControl::LdCtrlLoadCompleted(record)) => record.lsm_idx,
                Some(LoadControl::LdCtrlWriteRelMem(record)) => record.obj_idx,
                Some(LoadControl::LdCtrlWriteProp(record)) if matches!(record.prop_id, MCB_TABLE | 13) => {
                    record.obj_idx
                }
                _ => None,
            };

            // Machine 0 is the device's own and always stays.
            !machine.is_some_and(|machine| machine != 0 && unchanged.contains(&machine))
        });
        Procedure::from_controls(kept.cloned().collect())
    }
}

// ================================================================================
// Recording
// ================================================================================

/// The record of a download that ran `procedure` and left `executed`.
///
/// - `full` is the image the procedure was built with, before anything was
///   taken out of it for the device already holding it.
/// - `previous` is the image the download built on, where its stamp was
///   verified; an object none of whose segments the procedure loads keeps
///   its protected segments from there.
///
/// The stamped objects end before `first_application_object`. `None` where
/// the download wrote no control block table completely.
pub(super) fn record(
    first_application_object: u8,
    procedure: Option<&Procedure>,
    full: &Image,
    executed: &Image,
    previous: Option<&Image>,
) -> Option<DifferentialRecord> {
    let mut stamp = DownloadStamp::default();
    let mut image = Image::new();

    for object in FIRST_STAMPED_OBJECT..first_application_object {
        // Only a table the download owns in full says what the device now
        // holds for the object.
        let table = ResourceLocation::system_property(u16::from(object), MCB_TABLE, 0);

        let Some(table) = executed.find(&table).and_then(|index| executed.get(index)) else { continue };

        if table.mask().is_some_and(|mask| mask.iter().any(|owned| *owned != 0xFF)) {
            continue;
        }

        let rows = rows(table.data());
        stamp.objects.push(ObjectStamp { object_index: object, segments: rows.iter().map(|row| row.stamp).collect() });

        // The protected segments of the object, as its table lays them out
        // one after the other.
        let laid_out = || {
            let mut offset = 0;
            let mut ranges = Vec::new();
            for row in &rows {
                if row.stamp.protected {
                    ranges
                        .push(ImageRange::new(ResourceLocation::relative_memory(u16::from(object), offset), row.size));
                }

                offset += row.size;
            }

            ranges
        };

        // Which of them this download loaded: the segments its procedure
        // allocates for the object. A relative segment brings the whole
        // layout; an absolute one counts where it is checksum protected
        // non-volatile memory.
        let mut ranges = Vec::new();
        let mut loaded = false;

        for control in procedure.into_iter().flat_map(|procedure| procedure.controls()) {
            match control.transformed_from().or(control.as_record()) {
                Some(LoadControl::LdCtrlRelSegment(segment)) if segment.lsm_idx == Some(object) => {
                    loaded = true;

                    if rows.is_empty() {
                        let whole = ResourceLocation::relative_memory(u16::from(object), 0);
                        ranges.push(ImageRange::new(whole, segment.size));
                    } else {
                        ranges.extend(laid_out());
                    }
                }
                Some(LoadControl::LdCtrlAbsSegment(segment)) if segment.lsm_idx == Some(object) => {
                    loaded = true;

                    if segment.mem_type & 3 == 3 && segment.seg_flags & 0x80 != 0 {
                        let start = ResourceLocation::standard_memory(u32::from(segment.address));
                        ranges.push(ImageRange::new(start, u32::from(segment.size)));
                    }
                }
                _ => {}
            }
        }

        // An object the procedure loads nothing of holds what the previous
        // download recorded.
        let source = if loaded {
            Some(full)
        } else {
            ranges = laid_out();
            previous
        };

        for range in &ranges {
            for segment in source.into_iter().flat_map(Image::iter) {
                if let Some(owned) = owned_part(segment, range) {
                    image.merge(owned);
                }
            }
        }
    }

    (!stamp.objects.is_empty()).then_some(DifferentialRecord { stamp, image })
}

/// The part of `segment` from where `range` starts, at most as long as the
/// range, without the bytes at its ends the image does not own.
fn owned_part(segment: &Segment, range: &ImageRange) -> Option<Segment> {
    if !segment.location().same_address_space(&range.location) {
        return None;
    }

    let size = segment.data().len();
    let mut start = range.location.start().saturating_sub(segment.location().start()) as usize;
    let mut end = start.saturating_add(range.size as usize).min(size);
    let owned = |at: usize| segment.mask().is_none_or(|mask| mask[at] != 0);

    while start < end && !owned(start) {
        start += 1;
    }

    while start < end && !owned(end - 1) {
        end -= 1;
    }

    if start >= end {
        return None;
    }

    let mask = segment.mask().map(|mask| mask[start..end].to_vec());
    Segment::new(segment.location().offset(start as i64), segment.data()[start..end].to_vec(), mask).ok()
}

#[cfg(test)]
mod tests {
    use zweidraehte_ets_files::schema::{LdCtrlAbsSegment, LdCtrlRelSegment};

    use super::*;
    use crate::procedure::Control;

    /// A control block table of object `object`: each row's size, whether
    /// it is protected, and its checksum.
    fn table(object: u16, rows: &[(u32, bool, u16)], mask: Option<Vec<u8>>) -> Segment {
        let mut data = Vec::new();
        for (size, protected, checksum) in rows {
            data.extend(size.to_be_bytes());
            data.extend([u8::from(!protected), 0]);
            data.extend(checksum.to_be_bytes());
        }

        Segment::new(ResourceLocation::system_property(object, MCB_TABLE, 0), data, mask).expect("fixture table")
    }

    fn procedure(controls: Vec<LoadControl>) -> Procedure {
        let mut procedure = Procedure::new();

        for control in controls {
            procedure.append(Control::record(control).expect("fixture control"));
        }

        procedure
    }

    fn relative(object: u8) -> LoadControl {
        LoadControl::LdCtrlRelSegment(LdCtrlRelSegment { lsm_idx: Some(object), size: 6, ..Default::default() })
    }

    #[test]
    fn a_download_records_the_protected_segments_it_loaded_without_unowned_ends() {
        // Object 3 lays out a protected segment of four octets and an
        // unprotected one of two; the image owns all but its first octet.
        let mut image = Image::new();
        image.merge(table(3, &[(4, true, 0x1234), (2, false, 0xFFFF)], None));

        let memory = ResourceLocation::relative_memory(3, 0);
        image.merge(
            Segment::new(memory, vec![1, 2, 3, 4, 5, 6], Some(vec![0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])).expect("fixture"),
        );

        let recorded = record(4, Some(&procedure(vec![relative(3)])), &image, &image, None).expect("a stamp");
        assert_eq!(recorded.stamp.objects, [ObjectStamp {
            object_index: 3,
            segments: vec![SegmentStamp { protected: true, checksum: 0x1234 }, SegmentStamp {
                protected: false,
                checksum: 0xFFFF
            },],
        }]);

        let [kept] = recorded.image.segments() else { panic!("one segment: {:?}", recorded.image) };

        assert_eq!((kept.location().start(), kept.data()), (1, &[2, 3, 4][..]));
    }

    #[test]
    fn an_object_the_procedure_does_not_load_keeps_what_was_recorded_before() {
        let mut image = Image::new();
        image.merge(table(3, &[(2, true, 0x0001)], None));

        let mut previous = Image::new();
        previous.merge(Segment::unmasked(ResourceLocation::relative_memory(3, 0), vec![7, 8]));

        // Another object's segment loads nothing of object 3.
        let other = procedure(vec![relative(4)]);
        let recorded = record(5, Some(&other), &image, &image, Some(&previous)).expect("a stamp");
        assert_eq!(recorded.image, previous);

        // Without a verified previous image there is nothing to keep.
        let recorded = record(5, Some(&other), &image, &image, None).expect("a stamp");
        assert!(recorded.image.is_empty());
    }

    #[test]
    fn an_absolute_segment_counts_where_it_is_protected_non_volatile_memory() {
        let absolute = |mem_type, seg_flags| {
            LoadControl::LdCtrlAbsSegment(LdCtrlAbsSegment {
                lsm_idx: Some(3),
                address: 0x4000,
                size: 2,
                mem_type,
                seg_flags,
                ..Default::default()
            })
        };

        let mut image = Image::new();
        image.merge(table(3, &[(2, true, 0x0001)], None));
        image.merge(Segment::unmasked(ResourceLocation::standard_memory(0x4000), vec![9, 9]));

        let kept = |control| record(4, Some(&procedure(vec![control])), &image, &image, None).expect("a stamp").image;

        assert_eq!(kept(absolute(3, 0x80)).len(), 1);
        assert!(kept(absolute(2, 0x80)).is_empty());
        assert!(kept(absolute(3, 0x00)).is_empty());
    }

    #[test]
    fn a_table_the_download_owns_only_in_part_stamps_nothing() {
        let mut image = Image::new();
        let mut mask = vec![0xFF; ROW];
        mask[7] = 0;
        image.merge(table(3, &[(2, true, 0x0001)], Some(mask)));

        assert_eq!(record(4, Some(&procedure(vec![relative(3)])), &image, &image, None), None);

        // Objects from the first application object on are not stamped.
        let mut image = Image::new();
        image.merge(table(4, &[(2, true, 0x0001)], None));

        assert_eq!(record(4, None, &image, &image, None), None);
    }

    fn memory(start: u32, data: &[u8], mask: Option<&[u8]>) -> Segment {
        Segment::new(ResourceLocation::standard_memory(start), data.to_vec(), mask.map(<[u8]>::to_vec))
            .expect("fixture")
    }

    /// What `image` still owns of its only segment after leaving out
    /// `recorded`, with the count of bytes left out.
    fn left(image: Segment, recorded: Segment, shortest: u32) -> (Vec<u8>, u32) {
        let mut built = Image::new();
        built.merge(image);

        let mut held = Image::new();
        held.merge(recorded);

        let count = built.leave_out_recorded(&held, shortest);
        let segment = &built.segments()[0];
        (segment.mask().map_or_else(|| vec![0xFF; segment.data().len()], <[u8]>::to_vec), count)
    }

    #[test]
    fn equal_runs_are_left_out_at_the_start_at_the_end_and_where_long_enough() {
        // Equal, differing, a short equal run, differing, equal to the end.
        let recorded = memory(0x100, &[1, 1, 9, 2, 9, 3, 3], None);
        let image = || memory(0x100, &[1, 1, 0, 2, 0, 3, 3], None);
        let owned = 0xFF;

        // The run in the middle is shorter than worth leaving out.
        assert_eq!(left(image(), recorded.clone(), 2), (vec![0, 0, owned, owned, owned, 0, 0], 4));
        assert_eq!(left(image(), recorded.clone(), 1), (vec![0, 0, owned, 0, owned, 0, 0], 5));

        // Nothing equal, nothing left out, and the image keeps no mask.
        let other = memory(0x100, &[7; 7], None);
        assert_eq!(left(image(), other, 1).1, 0);
    }

    #[test]
    fn a_byte_the_image_does_not_own_extends_a_run_but_starts_none() {
        let recorded = memory(0, &[1, 1, 1, 1], None);

        // The unowned byte joins the equal run before it.
        let (mask, count) = left(memory(0, &[1, 0, 1, 5], Some(&[0xFF, 0, 0xFF, 0xFF])), recorded.clone(), 3);

        assert_eq!((mask, count), (vec![0, 0, 0, 0xFF], 2));

        // What the record does not own is never equal.
        let partly = memory(0, &[1, 1, 1, 1], Some(&[0xFF, 0, 0xFF, 0xFF]));
        assert_eq!(left(memory(0, &[1, 1, 1, 1], None), partly, 1), (vec![0, 0xFF, 0, 0], 3));
    }

    #[test]
    fn a_machine_with_nothing_left_to_write_loses_its_controls() {
        use zweidraehte_ets_files::schema::{LdCtrlConnect, LdCtrlLoad, LdCtrlLoadCompleted, LdCtrlWriteProp};

        let load = |machine| LoadControl::LdCtrlLoad(LdCtrlLoad { lsm_idx: Some(machine), ..Default::default() });
        let completed = |machine| {
            LoadControl::LdCtrlLoadCompleted(LdCtrlLoadCompleted { lsm_idx: Some(machine), ..Default::default() })
        };
        let table = |object, prop_id| {
            LoadControl::LdCtrlWriteProp(LdCtrlWriteProp { obj_idx: Some(object), prop_id, ..Default::default() })
        };
        let built = procedure(vec![
            LoadControl::LdCtrlConnect(LdCtrlConnect::default()),
            load(3),
            relative(3),
            table(3, MCB_TABLE),
            table(3, 99),
            completed(3),
            load(4),
            relative(4),
            completed(4),
        ]);

        // Machine 3 owns nothing any more; machine 4 still owns a byte.
        let mut image = Image::new();
        let unowned =
            Segment::new(ResourceLocation::relative_memory(3, 0), vec![1, 2], Some(vec![0, 0])).expect("fixture");
        image.merge(unowned);
        image.merge(
            Segment::new(ResourceLocation::relative_memory(4, 0), vec![1, 2], Some(vec![0, 0xFF])).expect("fixture"),
        );

        let reduced = built.without_unchanged_machines(&image);

        // The connect, the property write that describes no memory, and
        // all of machine 4 stay.
        assert_eq!(reduced.len(), 5);
        assert!(!reduced.controls().iter().any(|control| matches!(
            control.as_record(),
            Some(LoadControl::LdCtrlLoad(record)) if record.lsm_idx == Some(3)
        )));

        // With every machine still writing, the procedure stays as built.
        let mut image = Image::new();
        image.merge(Segment::unmasked(ResourceLocation::relative_memory(3, 0), vec![1]));
        image.merge(Segment::unmasked(ResourceLocation::relative_memory(4, 0), vec![1]));

        assert_eq!(built.without_unchanged_machines(&image).len(), built.len());
    }

    #[test]
    fn a_stamp_holds_while_protection_and_protected_checksums_are_the_same() {
        let recorded = ObjectStamp {
            object_index: 3,
            segments: vec![SegmentStamp { protected: true, checksum: 1 }, SegmentStamp {
                protected: false,
                checksum: 2,
            }],
        };
        let read = |first: (bool, u16), second: (bool, u16)| {
            [first, second].map(|(protected, checksum)| SegmentStamp { protected, checksum })
        };

        assert!(recorded.holds(&read((true, 1), (false, 2))));

        // An unprotected segment's checksum says nothing.
        assert!(recorded.holds(&read((true, 1), (false, 9))));
        assert!(!recorded.holds(&read((true, 9), (false, 2))));
        assert!(!recorded.holds(&read((true, 1), (true, 2))));
        assert!(!recorded.holds(&read((true, 1), (false, 2))[..1]));
    }
}
