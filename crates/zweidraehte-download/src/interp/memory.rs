//! Memory controls and the memory write path: data selection, the
//! verification policy, validity-mask runs and optimistic writes.

use zweidraehte_ets_files::schema::{LdCtrlLoadImageMem, LdCtrlLoadImageRelMem, LdCtrlWriteMem, LdCtrlWriteRelMem};

use super::property::selector;
use super::{Failure, Outcome, ProcedureRun, TABLE_REFERENCE};
use crate::access::{DeviceManagement, MemorySpace, ObjectSelector};
use crate::factory::FactoryProof;
use crate::location::{AddressSpace, ImageRange, ResourceLocation};

/// How a memory write is verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Policy {
    NoVerify,
    /// Read back after writing.
    Verify,
    /// The device verifies; device control PID 14 bit 2 is switched on.
    AutoVerify,
    /// Read first, write only what differs, verified.
    Optimistic,
}

/// Device control (device object PID 14) and its automatic-verify bit.
const DEVICE_CONTROL: u16 = 14;
const AUTO_VERIFY: u8 = 0x04;
/// Optimistic writes give up after this many consecutive chunks that held
/// a difference.
const MISMATCHING_CHUNKS: u32 = 4;
/// Bytes an optimistic run tests before it may give up on a poor ratio.
const TESTED_BEFORE_RATIO: u32 = 32;

pub(super) fn memory_space(name: Option<&str>) -> Outcome<MemorySpace> {
    match name.unwrap_or("Standard") {
        "Standard" => Ok(MemorySpace::Standard),
        "User" => Ok(MemorySpace::User),
        "LcSlave" => Ok(MemorySpace::LcSlave),
        "LcFilter" => Ok(MemorySpace::LcFilter),
        other => Err(Failure::unsupported(format!("memory space {other}"))),
    }
}

pub(super) fn image_space(space: MemorySpace) -> AddressSpace {
    match space {
        MemorySpace::Standard => AddressSpace::StandardMemory,
        MemorySpace::User => AddressSpace::UserMemory,
        MemorySpace::LcSlave => AddressSpace::LcSlaveMemory,
        MemorySpace::LcFilter => AddressSpace::LcFilterMemory,
    }
}

/// Whether a write sends image data rather than its inline data.
fn from_image(inline: Option<&str>, size: u32) -> bool {
    inline.is_none_or(|inline| inline.len() / 2 < size as usize)
}

/// Bytes to send and their validity mask, `None` when fully valid.
pub(super) type Selected = (Vec<u8>, Option<Vec<u8>>);

impl<D: DeviceManagement> ProcedureRun<'_, '_, D> {
    /// Bytes and validity a write sends: inline data at least `size` long, else
    /// the image segment at `location`, clipped to that segment's end.
    pub(super) fn select_data(
        &self,
        location: &ResourceLocation,
        size: u32,
        inline: Option<&str>,
    ) -> Outcome<Option<Selected>> {
        if let Some(inline) = inline {
            let bytes = super::inline(inline)?;
            if bytes.len() >= size as usize {
                return Ok(Some((bytes[..size as usize].to_vec(), None)));
            }
        }

        let Some(index) = self.image.find(location) else { return Ok(None) };

        let segment = self.image.get(index).expect("found segments exist");
        let from = (location.start() - segment.location().start()) as usize;

        let to = (from + size as usize).min(segment.data().len());
        if from >= to {
            return Ok(None);
        }

        Ok(Some((segment.data()[from..to].to_vec(), segment.mask().map(|mask| mask[from..to].to_vec()))))
    }
}

impl<D: DeviceManagement> ProcedureRun<'_, '_, D> {
    fn auto_verify_enabled(&self) -> bool {
        self.variables.memory_auto_verify.unwrap_or_else(|| self.target.profile.supports_memory_verify_mode())
            && self.target.session.device_control != Some(None)
    }

    /// Switch device control bit 2 to `on`, reading the byte first when it
    /// is unknown. Returns false when the device has no device control.
    async fn set_auto_verify(&mut self, on: bool) -> Outcome<bool> {
        let current = match self.target.session.device_control {
            Some(Some(byte)) => byte,
            Some(None) => return Ok(false),
            None => {
                if !on {
                    // Nothing switched it on.
                    return Ok(true);
                }

                match self.target.device.read_property(ObjectSelector::Index(0), DEVICE_CONTROL, 1, 1, 1).await {
                    Ok(bytes) if !bytes.is_empty() => bytes[0],
                    _ => {
                        self.target.session.device_control = Some(None);

                        return Ok(false);
                    }
                }
            }
        };

        let wanted = if on { current | AUTO_VERIFY } else { current & !AUTO_VERIFY };

        if wanted != current {
            self.target.device.write_property(ObjectSelector::Index(0), DEVICE_CONTROL, 1, 1, &[wanted], true).await?;
        }

        self.target.session.device_control = Some(Some(wanted));

        Ok(true)
    }

    /// Write `data` at an absolute address with `policy`, honouring the
    /// validity mask: zero-mask runs are skipped, fully valid runs written
    /// with the policy, and partly valid runs merged with live data and
    /// written verified.
    ///
    /// Masks with extended memory services use them for every memory
    /// write; that path leaves device control alone.
    ///
    /// A device that takes the standard services after an extended one
    /// failed ([`crate::Quirk::StandardMemoryAfterFailedExtended`]) has the
    /// whole write repeated by them: what the failed attempt wrote is
    /// written again, and verified as the standard path verifies.
    pub(super) async fn write_memory(
        &mut self,
        space: MemorySpace,
        address: u32,
        data: &[u8],
        mask: Option<&[u8]>,
        policy: Policy,
    ) -> Outcome {
        let extended = self.target.extended_memory();

        match self.write_memory_once(space, address, data, mask, policy).await {
            Err(failure)
                if extended
                    && matches!(failure.kind, super::ExecutionErrorKind::Access(_))
                    && self.target.falls_back_to_standard_memory(address, data.len()) =>
            {
                self.write_memory_once(space, address, data, mask, policy).await
            }
            outcome => outcome,
        }
    }

    async fn write_memory_once(
        &mut self,
        space: MemorySpace,
        address: u32,
        data: &[u8],
        mask: Option<&[u8]>,
        mut policy: Policy,
    ) -> Outcome {
        // Nothing valid to write leaves the device untouched, device control
        // included.
        if data.is_empty() || mask.is_some_and(|mask| mask.iter().all(|valid| *valid == 0)) {
            return Ok(());
        }

        let extended = self.target.extended_memory();

        if !extended {
            if policy == Policy::AutoVerify && !self.set_auto_verify(true).await? {
                policy = Policy::Verify;
            } else if matches!(policy, Policy::Verify | Policy::NoVerify) {
                self.set_auto_verify(false).await?;
            }
        } else if policy == Policy::AutoVerify && self.target.session.device_control == Some(None) {
            policy = Policy::Verify;
        }

        let Some(mask) = mask else {
            self.write_run(space, address, data, policy, extended).await?;

            return Ok(());
        };

        // A run that gave up on optimistic writing leaves the rest of the
        // write verified, until a gap of at least 256 bytes.
        let requested = policy;
        let mut written_to = 0;
        let mut start = 0;

        while start < data.len() {
            let class = |byte: u8| match byte {
                0 => 0,
                0xFF => 1,
                _ => 2,
            };
            let kind = class(mask[start]);
            let end = (start..data.len()).find(|index| class(mask[*index]) != kind).unwrap_or(data.len());
            let run_address = address + start as u32;

            match kind {
                0 => {}
                1 => {
                    if policy == Policy::Verify && requested == Policy::Optimistic && start - written_to >= 256 {
                        policy = Policy::Optimistic;
                    }

                    policy = self.write_run(space, run_address, &data[start..end], policy, extended).await?;
                    written_to = end;
                }
                _ => {
                    let live =
                        self.target.device.read_memory(space, run_address, (end - start) as u32, extended).await?;
                    let merged: Vec<u8> = (start..end)
                        .map(|index| (data[index] & mask[index]) | (live[index - start] & !mask[index]))
                        .collect();
                    let verify = policy != Policy::NoVerify;
                    self.target.device.write_memory(space, run_address, &merged, verify, extended).await?;
                    written_to = end;
                }
            }

            start = end;
        }

        Ok(())
    }

    /// Write a fully valid run; returns the policy the rest of the write
    /// continues with.
    async fn write_run(
        &mut self,
        space: MemorySpace,
        address: u32,
        data: &[u8],
        policy: Policy,
        extended: bool,
    ) -> Outcome<Policy> {
        if policy != Policy::Optimistic {
            let verify = policy != Policy::NoVerify;
            self.target.device.write_memory(space, address, data, verify, extended).await?;

            return Ok(policy);
        }

        // Read the device in chunks and write only the differing middle of
        // each. A run that mostly differs stops reading and writes the rest.
        let apdu = u32::from(self.target.max_apdu());
        let chunk = match space {
            _ if extended => apdu.saturating_sub(5),
            MemorySpace::Standard => (apdu.max(15) - 3).min(63),
            MemorySpace::User => (apdu.max(15) - 3).min(15),
            MemorySpace::LcSlave | MemorySpace::LcFilter => 11,
        }
        .max(1) as usize;
        let (mut matching, mut differing, mut consecutive) = (0u32, 0u32, 0u32);
        let mut offset = 0;

        while offset < data.len() {
            let end = (offset + chunk).min(data.len());
            let wanted = &data[offset..end];
            let live =
                self.target.device.read_memory(space, address + offset as u32, wanted.len() as u32, extended).await?;
            let different = wanted.iter().zip(&live).filter(|(want, have)| want != have).count() as u32;
            matching += wanted.len() as u32 - different;
            differing += different;

            if different == 0 {
                consecutive = 0;
            } else {
                consecutive += 1;

                let first = wanted.iter().zip(&live).position(|(want, have)| want != have).expect("a byte differs");
                let last = wanted.iter().zip(&live).rposition(|(want, have)| want != have).expect("a byte differs");
                let at = address + (offset + first) as u32;
                self.target.device.write_memory(space, at, &wanted[first..=last], true, extended).await?;
            }

            offset = end;

            let give_up = consecutive >= MISMATCHING_CHUNKS
                || (matching + differing >= TESTED_BEFORE_RATIO && 2 * differing > matching);
            if offset < data.len() && give_up {
                self.target
                    .device
                    .write_memory(space, address + offset as u32, &data[offset..], true, extended)
                    .await?;

                return Ok(Policy::Verify);
            }
        }

        Ok(Policy::Optimistic)
    }

    /// Register that the device filled the image segment at `location`
    /// with `fill` for `size` bytes.
    pub(super) fn register_fill(&mut self, location: &ResourceLocation, size: u32, fill: u8) {
        if let Some(index) = self.image.find(location) {
            let segment = self.image.get(index).expect("found segments exist");
            self.fills.push((ImageRange::new(*segment.location(), size), fill));
        }
    }

    /// Leave runs of a registered fill out of image data written at
    /// `location`.
    fn skip_fills(&self, location: &ResourceLocation, data: &[u8], mask: &mut Option<Vec<u8>>) {
        let written = ImageRange::new(*location, data.len() as u32);
        let threshold = usize::from(self.target.max_apdu().saturating_sub(7).min(31));

        for (range, fill) in self.fills.iter().filter(|(range, _)| range.overlaps(&written)) {
            let from = range.location.start().saturating_sub(location.start()) as usize;
            let to = ((range.location.start() + range.size).saturating_sub(location.start()) as usize).min(data.len());
            let valid = mask.get_or_insert_with(|| vec![0xFF; data.len()]);
            skip_runs(valid, from, to, threshold, |index| data[index] == *fill);
        }
    }

    /// Minimum run worth omitting from a write. Shorter gaps cost less to transmit
    /// than an extra write request.
    fn shortest_skipped_run(&self) -> usize {
        usize::from(self.target.max_apdu().saturating_sub(7).min(31))
    }

    /// Leave out of memory written at `location` what the device holds
    /// there from the factory. Factory data counts where it starts inside
    /// the written range.
    fn skip_held_memory(&self, location: &ResourceLocation, data: &[u8], mask: &mut Option<Vec<u8>>) {
        let memory = matches!(
            location.space(),
            AddressSpace::StandardMemory | AddressSpace::RelativeMemory | AddressSpace::RelativeMemoryByObjectType
        );
        if !memory {
            return;
        }

        let threshold = self.shortest_skipped_run();

        for (held_at, held) in &self.held {
            let Some(from) = held_at.start().checked_sub(location.start()).map(|from| from as usize) else { continue };

            if !held_at.same_address_space(location) || from >= data.len() {
                continue;
            }

            let to = (from + held.len()).min(data.len());
            let valid = mask.get_or_insert_with(|| vec![0xFF; data.len()]);
            skip_runs(valid, from, to, threshold, |index| data[index] == held[index - from]);
        }
    }

    /// Leave out of a property written at `location` what the device holds
    /// there from the factory, and complete from it what the image defines
    /// only in part. `element` is the octets of one element.
    ///
    /// A property is written in whole elements, so unlike memory it is
    /// left out only as a whole. Where it differs, the factory data fills
    /// what the image leaves open and would otherwise have to be read from
    /// the device first: the undefined bits of a byte, the undefined bytes
    /// of an element that has defined ones, and undefined runs too short
    /// to write around.
    pub(super) fn skip_held_property(
        &self,
        location: &ResourceLocation,
        data: &mut [u8],
        mask: &mut Option<Vec<u8>>,
        element: usize,
    ) {
        let Some((_, held)) = self.held.iter().find(|(held_at, _)| held_at == location) else { return };

        // Factory data that ends before the write says nothing of the rest.
        let held = |index: usize| held.get(index).copied();

        let valid = |mask: &Option<Vec<u8>>, index: usize| mask.as_ref().map_or(0xFF, |mask| mask[index]);
        if (0..data.len()).all(|index| valid(mask, index) == 0 || held(index) == Some(data[index])) {
            *mask = Some(vec![0; data.len()]);

            return;
        }

        // Only an image that defines the range in part has anything to
        // complete.
        let partly = |mask: &&mut Vec<u8>| mask.iter().any(|byte| *byte != 0xFF) && mask.iter().any(|byte| *byte != 0);

        let Some(mask) = mask.as_mut().filter(partly) else { return };

        let fill = |data: &mut [u8], mask: &mut [u8], index: usize| {
            if let Some(held) = held(index) {
                data[index] = (data[index] & mask[index]) | (held & !mask[index]);
                mask[index] = 0xFF;
            }
        };

        for index in 0..data.len() {
            if mask[index] != 0 && mask[index] != 0xFF {
                fill(data, mask, index);
            }
        }

        if element > 1 {
            for start in (0..data.len()).step_by(element) {
                let end = (start + element).min(data.len());

                if mask[start..end].contains(&0) && mask[start..end].iter().any(|byte| *byte != 0) {
                    (start..end).for_each(|index| fill(data, mask, index));
                }
            }
        }

        let threshold = self.shortest_skipped_run();
        let mut start = 0;

        while start < data.len() {
            if mask[start] != 0 {
                start += 1;

                continue;
            }

            let end = (start..data.len()).find(|index| mask[*index] != 0).unwrap_or(data.len());

            // An undefined run up to the end is simply not written.
            if end < data.len() && end - start < threshold {
                (start..end).for_each(|index| fill(data, mask, index));
            }

            start = end;
        }
    }

    /// The absolute address of `offset` in an object's relative memory.
    pub(super) async fn relative_address(&mut self, object: ObjectSelector, offset: u32) -> Outcome<u32> {
        self.target.relative_address(object, offset).await
    }
}

impl<D: DeviceManagement> super::Target<'_, D> {
    /// The absolute address of `offset` in an object's relative memory:
    /// behind the base its table reference names, which is asked once and
    /// kept for the session.
    pub(super) async fn relative_address(&mut self, object: ObjectSelector, offset: u32) -> Outcome<u32> {
        let index = self.indexed(object).await?;

        let base = match self.session.relative_bases.get(&index) {
            Some(base) => *base,
            None => {
                let bytes = self.device.read_property(ObjectSelector::Index(index), TABLE_REFERENCE, 1, 1, 0).await?;
                let base = bytes.iter().fold(0u32, |value, byte| (value << 8) | u32::from(*byte));
                self.session.relative_bases.insert(index, base);

                base
            }
        };

        Ok(base.wrapping_add(offset))
    }
}

/// Clear the validity of the runs in `from..to` whose bytes the device
/// `holds` already: a run at either end of the range, and inner runs of at
/// least `threshold` bytes.
fn skip_runs(mask: &mut [u8], from: usize, to: usize, threshold: usize, holds: impl Fn(usize) -> bool) {
    let mut start = from;

    while start < to {
        if !holds(start) {
            start += 1;

            continue;
        }

        let end = (start..to).find(|index| !holds(*index)).unwrap_or(to);

        if start == from || end == to || end - start >= threshold.max(1) {
            mask[start..end].fill(0);
        }

        start = end;
    }
}

impl<D: DeviceManagement> ProcedureRun<'_, '_, D> {
    /// Whether the device shows that it holds its factory data, after a master
    /// reset with `erase_code` returned it there. A device that does not
    /// answer the question does not.
    pub(super) async fn holds_factory_data(&mut self, proof: &FactoryProof, erase_code: u8) -> Outcome<bool> {
        match proof {
            FactoryProof::None => Ok(true),
            FactoryProof::Checksums(stamp) => {
                self.target.connect().await?;

                // TODO: a rehearsal shows the read of the first object only,
                // as the check ends with the first that differs.
                Ok(crate::load::holds_stamp(self.target.device, stamp).await || self.comparisons_hold)
            }
            FactoryProof::Values(values) => {
                self.target.connect().await?;

                for (location, expected) in values {
                    let Ok(read) = self.target.read_resource(location, expected.len() as u32).await else {
                        return Ok(false);
                    };

                    // A value of four octets is two checksums: of the
                    // parameters, then of the links. A reset of one part proves
                    // only its own, and a reset of both is taken at its word.
                    let proven = match (expected.len(), erase_code) {
                        (4, 5) => read.get(..2) == Some(&expected[..2]),
                        (4, 6) => read.get(2..) == Some(&expected[2..]),
                        (4, _) => true,
                        _ => read == *expected,
                    };
                    if !proven && !self.comparisons_hold {
                        return Ok(false);
                    }
                }

                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

pub(super) fn relative_location(object: ObjectSelector, offset: u32) -> ResourceLocation {
    match object {
        ObjectSelector::Index(index) => ResourceLocation::relative_memory(index, offset),
        ObjectSelector::Type { object_type, occurrence } => {
            ResourceLocation::relative_memory_by_object_type(object_type, occurrence, offset)
        }
    }
}

// ================================================================================
// Controls
// ================================================================================

impl<D: DeviceManagement> ProcedureRun<'_, '_, D> {
    pub(super) async fn write_mem(&mut self, write: &LdCtrlWriteMem) -> Outcome {
        let space = memory_space(write.address_space.as_deref())?;
        let location = ResourceLocation::memory(image_space(space), write.address);

        let Some((data, mut mask)) = self.select_data(&location, write.size, write.inline_data.as_deref())? else {
            return Ok(());
        };

        if from_image(write.inline_data.as_deref(), write.size) {
            self.skip_fills(&location, &data, &mut mask);
            self.skip_held_memory(&location, &data, &mut mask);
        }

        let policy = self.write_mem_policy(write.verify, space);
        self.write_memory(space, write.address, &data, mask.as_deref(), policy).await
    }

    /// The policy of an absolute memory write.
    fn write_mem_policy(&self, verify: bool, space: MemorySpace) -> Policy {
        if !verify {
            Policy::NoVerify
        } else if self.auto_verify_enabled() {
            Policy::AutoVerify
        } else if self.variables.optimistic_write && space != MemorySpace::LcFilter {
            Policy::Optimistic
        } else {
            Policy::Verify
        }
    }

    /// Write an absolute range from the image, verified, as segment allocation
    /// does after a successful `AbsSegment`.
    pub(super) async fn write_image_range(&mut self, address: u32, size: u32) -> Outcome {
        let location = ResourceLocation::standard_memory(address);

        let Some((data, mut mask)) = self.select_data(&location, size, None)? else { return Ok(()) };

        // It is a write from the image like any other.
        self.skip_fills(&location, &data, &mut mask);
        self.skip_held_memory(&location, &data, &mut mask);
        let policy = self.write_mem_policy(true, MemorySpace::Standard);
        self.write_memory(MemorySpace::Standard, address, &data, mask.as_deref(), policy).await
    }

    pub(super) async fn write_rel_mem(&mut self, write: &LdCtrlWriteRelMem) -> Outcome {
        let object = selector(write.obj_idx, write.obj_type, write.occurrence)?;
        let location = relative_location(object, write.offset);

        let Some((data, mask)) = self.select_data(&location, write.size, write.inline_data.as_deref())? else {
            return Ok(());
        };

        let mut mask = mask;

        if from_image(write.inline_data.as_deref(), write.size) {
            self.skip_fills(&location, &data, &mut mask);
            self.skip_held_memory(&location, &data, &mut mask);
        }

        // A write with nothing valid neither locates nor reads the base.
        if mask.as_ref().is_some_and(|mask| mask.iter().all(|byte| *byte == 0)) {
            return Ok(());
        }

        let address = self.relative_address(object, write.offset).await?;

        // Relative writes are never optimistic.
        let policy = if !write.verify {
            Policy::NoVerify
        } else if self.auto_verify_enabled() {
            Policy::AutoVerify
        } else {
            Policy::Verify
        };

        // A device that is written without the extended services after one of
        // them failed gets the whole segment again that way, wherever it
        // lies: unlike an absolute location, a relative one is reached by the
        // user memory service beyond 64 KiB.
        //
        // What is repeated is the access, not the memory service alone: it
        // starts over with where the segment lies, so an object named by its
        // type is looked up again. Its base address is still known.
        // TODO: a relative read that falls back (`load_image_rel_mem`,
        // `compare_rel_mem`) repeats the memory service only.
        let extended = self.target.extended_memory();

        match self.write_relative(address, &data, mask.as_deref(), policy).await {
            Err(failure)
                if extended
                    && matches!(failure.kind, super::ExecutionErrorKind::Access(_))
                    && self.target.falls_back_from_extended_memory(true) =>
            {
                let address = self.relative_address(object, write.offset).await?;
                self.write_relative(address, &data, mask.as_deref(), policy).await
            }
            outcome => outcome,
        }
    }

    /// Write a relative segment's `data` at the absolute `address` it resolved
    /// to. Without extended memory services, memory from 10000h on is user
    /// memory; a write crossing it is split there.
    ///
    /// A failed extended service is the caller's to answer, which knows how
    /// the address was found: the writes here do not fall back by themselves.
    async fn write_relative(&mut self, address: u32, data: &[u8], mask: Option<&[u8]>, policy: Policy) -> Outcome {
        let end = u64::from(address) + data.len() as u64;
        if self.target.extended_memory() || end <= 0x1_0000 {
            return self.write_memory_once(MemorySpace::Standard, address, data, mask, policy).await;
        }

        if address >= 0x1_0000 {
            return self.write_memory_once(MemorySpace::User, address, data, mask, policy).await;
        }

        let split = (0x1_0000 - address) as usize;

        let (low_mask, high_mask) = match mask {
            Some(mask) => (Some(&mask[..split]), Some(&mask[split..])),
            None => (None, None),
        };

        self.write_memory_once(MemorySpace::Standard, address, &data[..split], low_mask, policy).await?;
        self.write_memory_once(MemorySpace::User, 0x1_0000, &data[split..], high_mask, policy).await
    }

    /// Fill the image's undefined bytes in a range from the device.
    async fn load_image(&mut self, location: ResourceLocation, size: u32, space: MemorySpace, address: u32) -> Outcome {
        let index = self.image.find_or_add(&location, size).map_err(|error| Failure::invalid(error.to_string()))?;
        let segment = self.image.get(index).expect("found segments exist");
        let from = (location.start() - segment.location().start()) as usize;
        let to = (from + size as usize).min(segment.data().len());
        let mask: Vec<u8> = segment.mask().map_or_else(|| vec![0; to - from], |mask| mask[from..to].to_vec());

        // Fully valid bytes at either end are not read.
        let Some(first) = mask.iter().position(|byte| *byte != 0xFF) else { return Ok(()) };

        let last = mask.iter().rposition(|byte| *byte != 0xFF).expect("a byte is not valid");
        let live = self.target.read_memory(space, address + first as u32, (last - first + 1) as u32).await?;

        let segment = self.image.get_mut(index).expect("found segments exist");

        if segment.mask().is_none() {
            segment
                .set_mask(Some(vec![0; segment.data().len()]))
                .map_err(|error| Failure::invalid(error.to_string()))?;
        }

        // image = (image & mask) | (device & !mask); the read bytes are valid.
        for (offset, byte) in live.iter().enumerate() {
            let at = location.start() + (first + offset) as u32;
            let valid = mask[first + offset];
            segment.merge_byte(at, *byte, !valid).map_err(|error| Failure::invalid(error.to_string()))?;
        }

        Ok(())
    }

    pub(super) async fn load_image_mem(&mut self, load: &LdCtrlLoadImageMem) -> Outcome {
        let space = memory_space(load.address_space.as_deref())?;
        let location = ResourceLocation::memory(image_space(space), load.address);
        self.load_image(location, load.size, space, load.address).await
    }

    pub(super) async fn load_image_rel_mem(&mut self, load: &LdCtrlLoadImageRelMem) -> Outcome {
        let object = selector(load.obj_idx, load.obj_type, load.occurrence)?;
        let address = self.relative_address(object, load.offset).await?;
        let space = self.relative_space(address);
        self.load_image(relative_location(object, load.offset), load.size, space, address).await
    }

    /// Extended memory services address all of memory as standard memory.
    /// Without them, memory from 10000h on is user memory, addressed
    /// absolutely.
    // TODO: split a read that crosses 10000h, as relative writes do.
    pub(super) fn relative_space(&self, address: u32) -> MemorySpace {
        if address < 0x1_0000 || self.target.extended_memory() { MemorySpace::Standard } else { MemorySpace::User }
    }
}
