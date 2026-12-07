//! Recorded device state used to plan subsequent programming tasks.
//!
//! The load task reads and updates this state; the project persists it per
//! device. Updates are staged by operation, not atomic for a whole request:
//! a successful connection already shows the individual address is loaded,
//! while the application flags change only when the procedure completes.

use zweidraehte_util::secret::SecretBytes;

/// One device's programming state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceProgrammingState {
    pub individual_address_loaded: bool,
    /// Medium configuration (IP, RF, PL) as the last completed download set
    /// it.
    pub medium_config_loaded: bool,
    pub application_program_loaded: bool,
    pub parameters_loaded: bool,
    pub communication_part_loaded: bool,
    /// The serial number the device last reported.
    pub serial_number: Option<[u8; 6]>,
    /// The largest APDU the last connection to the device carried.
    pub used_max_apdu: Option<u16>,
    /// Last tool key known to be active on the device.
    pub loaded_key: LoadedKey,
    /// The association table row width (2 or 4) the device reported, where
    /// its mask leaves the width to the device (System B).
    pub association_entry_size: Option<u8>,
    /// The last secure sequence number the device is known to have sent,
    /// as its receivers' replay protection knows it. Commissioning Data
    /// Secure raises the device's sending sequence number above it.
    pub last_valid_sequence: Option<u64>,
    /// The stamp and image the last download that loaded parameters
    /// recorded, where the device's mask keeps a download stamp.
    pub differential: Option<crate::load::DifferentialRecord>,
    // TODO: the device's own maximum APDU and MAC and the last download
    // time, as later stages read them. What it passes on as a coupler is
    // reported with a load's outcome (`LoadOutcome::coupler_lengths`).
}

/// Recorded state of the device's Data Secure tool key.
#[derive(Clone, Default, PartialEq, Eq)]
pub enum LoadedKey {
    /// Never established, or forgotten after the device was replaced.
    #[default]
    Unknown,
    /// The device runs without an active tool key: security is off.
    None,
    Key(SecretBytes),
}

impl LoadedKey {
    /// The key, when one is known to be active.
    pub fn key(&self) -> Option<&[u8; 16]> {
        match self {
            Self::Key(key) => key.key16_ref().ok(),
            Self::Unknown | Self::None => None,
        }
    }
}

impl DeviceProgrammingState {
    /// Select the credential for a task that preserves the device's security state.
    /// Use the last known active tool key and recorded serial number, or plaintext
    /// when no active key is known.
    pub fn credential(&self) -> crate::access::Credential {
        use crate::access::Credential;

        self.loaded_key.key().map_or(Credential::Plain, |key| Credential::secure(*key, self.serial_number))
    }
}

impl std::fmt::Debug for LoadedKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unknown => formatter.write_str("Unknown"),
            Self::None => formatter.write_str("None"),
            Self::Key(_) => formatter.write_str("Key([REDACTED])"),
        }
    }
}

// ================================================================================
// Persistence
// ================================================================================

impl DeviceProgrammingState {
    /// The project's record of this state. The loaded key is recorded by
    /// its fingerprint; the key itself belongs in the key store. The
    /// differential image is recorded by the hashes of its files; the
    /// files themselves are [`Self::image_files`].
    pub fn to_record(&self) -> zweidraehte_project::DeviceProgrammingRecord {
        let mut record = zweidraehte_project::DeviceProgrammingRecord::default();
        self.update_record(&mut record);

        record
    }

    /// Bring `record` up to this state. What only the project records (the
    /// address and the loaded builds) is left for the caller.
    pub fn update_record(&self, record: &mut zweidraehte_project::DeviceProgrammingRecord) {
        use zweidraehte_project::LoadedKeyRecord;
        record.individual_address_loaded = self.individual_address_loaded;
        record.medium_config_loaded = self.medium_config_loaded;
        record.application_program_loaded = self.application_program_loaded;
        record.parameters_loaded = self.parameters_loaded;
        record.communication_part_loaded = self.communication_part_loaded;
        record.serial_number = self.serial_number;
        record.used_max_apdu = self.used_max_apdu;
        record.association_entry_size = self.association_entry_size;
        record.loaded_key = match &self.loaded_key {
            LoadedKey::Unknown => LoadedKeyRecord::Unknown,
            LoadedKey::None => LoadedKeyRecord::None,
            LoadedKey::Key(key) => LoadedKeyRecord::Key { fingerprint: key.fingerprint() },
        };
        record.differential = self.differential.as_ref().and_then(|recorded| {
            let files = image_areas(&recorded.image)?;
            Some(zweidraehte_project::DifferentialRecord {
                stamp: recorded
                    .stamp
                    .objects
                    .iter()
                    .map(|object| zweidraehte_project::StampedObjectRecord {
                        object: object.object_index,
                        segments: object
                            .segments
                            .iter()
                            .map(|segment| zweidraehte_project::StampedSegmentRecord {
                                protected: segment.protected,
                                checksum: segment.checksum,
                            })
                            .collect(),
                    })
                    .collect(),
                images: files
                    .into_iter()
                    .map(|(name, area)| {
                        let sha256 = text_digest(&area.text);
                        let partial =
                            area.partial.iter().map(|(address, mask)| (*address, format!("{mask:02X}"))).collect();
                        (name, zweidraehte_project::ImageFileRecord { sha256, segments: area.segments, partial })
                    })
                    .collect(),
            })
        });
    }

    /// The files of the differential image, as name and text: Intel HEX,
    /// one per memory area, holding the bytes the image owns. They go with
    /// the record [`Self::update_record`] writes, which names each by the
    /// hash of its text. Empty where there is no differential record, or
    /// where its image lies in memory no file is defined for.
    pub fn image_files(&self) -> Vec<(String, String)> {
        self.differential
            .as_ref()
            .and_then(|recorded| image_areas(&recorded.image))
            .map(|areas| areas.into_iter().map(|(name, area)| (name, area.text)).collect())
            .unwrap_or_default()
    }

    /// The state a record describes.
    ///
    /// - `resolve` finds a key by fingerprint; a key it no longer finds is
    ///   unknown again, so the next load tries every candidate.
    /// - `image` reads the text of an image file by name. A differential
    ///   record one of whose files is missing, changed or unreadable is
    ///   dropped as a whole: the next partial download then builds on
    ///   nothing, which costs time and no correctness.
    pub fn from_record(
        record: &zweidraehte_project::DeviceProgrammingRecord,
        resolve: impl FnOnce(&[u8; 32]) -> Option<SecretBytes>,
        image: impl Fn(&str) -> Option<String>,
    ) -> Self {
        use zweidraehte_project::LoadedKeyRecord;
        Self {
            individual_address_loaded: record.individual_address_loaded,
            medium_config_loaded: record.medium_config_loaded,
            application_program_loaded: record.application_program_loaded,
            parameters_loaded: record.parameters_loaded,
            communication_part_loaded: record.communication_part_loaded,
            serial_number: record.serial_number,
            used_max_apdu: record.used_max_apdu,
            association_entry_size: record.association_entry_size,
            // Sequence observations live beside the record, not in it.
            last_valid_sequence: None,
            differential: record.differential.as_ref().and_then(|recorded| differential_from_record(recorded, image)),
            loaded_key: match record.loaded_key {
                LoadedKeyRecord::Unknown => LoadedKey::Unknown,
                LoadedKeyRecord::None => LoadedKey::None,
                LoadedKeyRecord::Key { fingerprint } => {
                    resolve(&fingerprint).map_or(LoadedKey::Unknown, LoadedKey::Key)
                }
            },
        }
    }
}

// ================================================================================
// The differential image as files
// ================================================================================
//
// An image file is Intel HEX: plain text every hex tool reads. One file
// holds one memory area, since each interface object's relative memory
// counts its offsets from zero: `object-3` is the relative memory of
// object 3, `memory` the device's standard memory. Addresses are offsets
// into the area, so a device that moves a segment does not outdate the
// file. A byte the image does not own is a gap between data records. A
// byte it owns only some bits of is in the file whole; which bits count is
// in the record, a mask per such byte.

/// Intel HEX data bytes per record. KNX tools expect 16.
const HEX_RECORD_BYTES: usize = 16;

/// One memory area of an image: its segments' extents, the bytes it owns
/// only in part with their masks, and its file.
struct ImageArea {
    segments: Vec<(u32, u32)>,
    partial: Vec<(u32, u8)>,
    text: String,
}

/// An area while its segments are collected.
#[derive(Default)]
struct AreaRecords {
    segments: Vec<(u32, u32)>,
    partial: Vec<(u32, u8)>,
    records: Vec<ihex::Record>,
    /// The upper address half the last extended address record set.
    page: u16,
}

/// The name of the file a segment at `location` belongs in.
fn area_name(location: &crate::ResourceLocation) -> Option<String> {
    match location.space() {
        crate::AddressSpace::RelativeMemory => Some(format!("object-{}", location.object())),
        crate::AddressSpace::StandardMemory => Some("memory".to_owned()),
        _ => None,
    }
}

/// Group the image by memory area. Return `None` if a segment belongs to an area
/// without a defined file format.
fn image_areas(image: &crate::Image) -> Option<std::collections::BTreeMap<String, ImageArea>> {
    let mut areas = std::collections::BTreeMap::<String, AreaRecords>::new();
    for segment in image.iter() {
        let area = areas.entry(area_name(segment.location())?).or_default();
        let start = segment.location().start();
        area.segments.push((start, segment.size()));

        let ownership = |at: usize| segment.mask().map_or(0xFF, |mask| mask[at]);
        let owned = |at: usize| ownership(at) != 0;

        for at in 0..segment.data().len() {
            if !matches!(ownership(at), 0 | 0xFF) {
                area.partial.push((start + at as u32, ownership(at)));
            }
        }

        let mut at = 0;

        while at < segment.data().len() {
            if !owned(at) {
                at += 1;

                continue;
            }

            // One record: owned bytes up to the record size, within one
            // 64 KiB page of the address.
            let address = start + at as u32;
            let page_left = 0x1_0000 - (address & 0xFFFF) as usize;
            let mut end = at;

            while end < segment.data().len() && end - at < HEX_RECORD_BYTES.min(page_left) && owned(end) {
                end += 1;
            }

            if (address >> 16) as u16 != area.page {
                area.page = (address >> 16) as u16;
                area.records.push(ihex::Record::ExtendedLinearAddress(area.page));
            }

            area.records.push(ihex::Record::Data { offset: address as u16, value: segment.data()[at..end].to_vec() });
            at = end;
        }
    }

    areas
        .into_iter()
        .map(|(name, mut area)| {
            area.records.push(ihex::Record::EndOfFile);

            let text = ihex::create_object_file_representation(&area.records).ok()?;

            Some((name, ImageArea { segments: area.segments, partial: area.partial, text }))
        })
        .collect()
}

/// The SHA-256 of an image file's text, in hex.
fn text_digest(text: &str) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(text.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The differential record `recorded` describes, with its image read back
/// from its files through `image`. `None` where any file is not the one
/// the record names, or does not fit the segments it states.
fn differential_from_record(
    recorded: &zweidraehte_project::DifferentialRecord,
    image: impl Fn(&str) -> Option<String>,
) -> Option<crate::load::DifferentialRecord> {
    let mut restored = crate::Image::new();

    for (name, file) in &recorded.images {
        let text = image(name)?;
        if text_digest(&text) != file.sha256 {
            return None;
        }

        let location = |start| match name.strip_prefix("object-") {
            Some(object) => object.parse().ok().map(|object| crate::ResourceLocation::relative_memory(object, start)),
            None => (name == "memory").then(|| crate::ResourceLocation::standard_memory(start)),
        };

        // Every segment starts out owning nothing; the file's records own
        // the bytes they bring.
        let mut segments: Vec<(u32, Vec<u8>, Vec<u8>)> = file
            .segments
            .iter()
            .map(|(start, size)| (*start, vec![0; *size as usize], vec![0; *size as usize]))
            .collect();
        let mut upper = 0u32;

        for record in ihex::Reader::new(&text) {
            match record.ok()? {
                ihex::Record::ExtendedLinearAddress(page) => upper = u32::from(page) << 16,
                ihex::Record::Data { offset, value } => {
                    let address = upper | u32::from(offset);
                    let (start, data, mask) = segments.iter_mut().find(|(start, data, _)| {
                        address >= *start && u64::from(address - *start) + value.len() as u64 <= data.len() as u64
                    })?;
                    let at = (address - *start) as usize;
                    data[at..at + value.len()].copy_from_slice(&value);
                    mask[at..at + value.len()].fill(0xFF);
                }
                ihex::Record::EndOfFile => break,
                _ => return None,
            }
        }

        // A byte owned in part is one the file brought, with a mask that
        // owns some of its bits and not all.
        for (address, bits) in &file.partial {
            let bits = u8::from_str_radix(bits, 16).ok().filter(|bits| !matches!(bits, 0 | 0xFF))?;
            let (start, _, mask) = segments
                .iter_mut()
                .find(|(start, data, _)| *address >= *start && ((*address - *start) as usize) < data.len())?;

            let owned = &mut mask[(*address - *start) as usize];
            if *owned != 0xFF {
                return None;
            }

            *owned = bits;
        }

        for (start, data, mask) in segments {
            let mask = mask.iter().any(|owned| *owned != 0xFF).then_some(mask);
            restored.merge(crate::Segment::new(location(start)?, data, mask).ok()?);
        }
    }

    Some(crate::load::DifferentialRecord {
        stamp: crate::load::DownloadStamp {
            objects: recorded
                .stamp
                .iter()
                .map(|object| crate::load::ObjectStamp {
                    object_index: object.object,
                    segments: object
                        .segments
                        .iter()
                        .map(|segment| crate::load::SegmentStamp {
                            protected: segment.protected,
                            checksum: segment.checksum,
                        })
                        .collect(),
                })
                .collect(),
        },
        image: restored,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_name_keys_by_fingerprint_and_forget_unresolvable_ones() {
        let key = SecretBytes::from([0x42u8; 16]);
        let state = DeviceProgrammingState {
            application_program_loaded: true,
            serial_number: Some([0, 0xFA, 0, 0, 0, 1]),
            loaded_key: LoadedKey::Key(key.clone()),
            ..Default::default()
        };
        let record = state.to_record();
        assert_eq!(record.loaded_key, zweidraehte_project::LoadedKeyRecord::Key { fingerprint: key.fingerprint() });

        // The serialized record carries no key bytes.
        let json = serde_json::to_string(&record).expect("records serialize");
        assert!(!json.contains("66,66,66"));

        assert_eq!(DeviceProgrammingState::from_record(&record, |_| Some(key.clone()), |_| None), state);

        let forgotten = DeviceProgrammingState::from_record(&record, |_| None, |_| None);
        assert_eq!(forgotten.loaded_key, LoadedKey::Unknown);
        assert!(forgotten.application_program_loaded);
    }

    /// A state whose differential image has an owned run split by a gap
    /// in object 3, a segment past 64 KiB in object 4, and one in standard
    /// memory.
    fn stamped() -> DeviceProgrammingState {
        use crate::load::{DifferentialRecord, DownloadStamp, ObjectStamp, SegmentStamp};
        use crate::{Image, ResourceLocation, Segment};

        let mut image = Image::new();
        let gapped: Vec<u8> = (0..40).collect();
        let mut mask = vec![0xFF; 40];
        mask[..2].fill(0);
        mask[20] = 0;

        // One byte the image owns only the low half of.
        mask[30] = 0x0F;
        image.merge(Segment::new(ResourceLocation::relative_memory(3, 0), gapped, Some(mask)).expect("fixture"));
        image.merge(Segment::unmasked(ResourceLocation::relative_memory(4, 0x1_FFFE), vec![0xA1, 0xA2, 0xA3, 0xA4]));
        image.merge(Segment::unmasked(ResourceLocation::standard_memory(0x4000), vec![0x55; 3]));

        DeviceProgrammingState {
            differential: Some(DifferentialRecord {
                stamp: DownloadStamp {
                    objects: vec![ObjectStamp {
                        object_index: 3,
                        segments: vec![SegmentStamp { protected: true, checksum: 0x0173 }],
                    }],
                },
                image,
            }),
            ..Default::default()
        }
    }

    #[test]
    fn a_differential_record_comes_back_from_its_image_files() {
        let state = stamped();
        let record = state.to_record();

        let files: std::collections::BTreeMap<String, String> = state.image_files().into_iter().collect();

        assert_eq!(files.keys().collect::<Vec<_>>(), ["memory", "object-3", "object-4"]);

        // The files are Intel HEX: object 3 starts at the first owned byte,
        // and the journaled record carries none of the image's bytes.
        assert!(files["object-3"].starts_with(":10000200020304050607"), "{}", files["object-3"]);
        assert!(files["object-4"].contains(":020000040001F9"), "{}", files["object-4"]);
        assert!(files.values().all(|text| text.ends_with(":00000001FF\n")));

        let json = serde_json::to_string(&record).expect("records serialize");
        assert!(!json.contains("161,162") && !json.to_lowercase().contains("a1a2"));

        // The byte owned in part is in the file whole, and the record says
        // which of its bits count.
        let partly = &record.differential.as_ref().expect("a record").images["object-3"].partial;
        assert_eq!(partly, &[(30, "0F".to_owned())]);

        let restored = DeviceProgrammingState::from_record(&record, |_| None, |name| files.get(name).cloned());
        let (kept, original) = (restored.differential.expect("a record"), state.differential.expect("a record"));

        assert_eq!(kept.stamp, original.stamp);

        // The same segments own the same bytes with the same values.
        assert_eq!(kept.image.len(), original.image.len());

        for (kept, original) in kept.image.iter().zip(original.image.iter()) {
            assert_eq!((kept.location(), kept.size()), (original.location(), original.size()));
            for at in 0..original.data().len() {
                let ownership = |segment: &crate::Segment| segment.mask().map_or(0xFF, |mask| mask[at]);

                assert_eq!(ownership(kept), ownership(original), "ownership at {at}");

                if ownership(original) != 0 {
                    assert_eq!(kept.data()[at], original.data()[at], "value at {at}");
                }
            }
        }
    }

    #[test]
    fn a_differential_record_is_void_without_exactly_its_files() {
        let state = stamped();
        let record = state.to_record();
        let files: std::collections::BTreeMap<String, String> = state.image_files().into_iter().collect();
        let restored = |read: &dyn Fn(&str) -> Option<String>| {
            DeviceProgrammingState::from_record(&record, |_| None, read).differential
        };

        assert!(restored(&|name| files.get(name).cloned()).is_some());

        // A file that is missing, or was changed since.
        assert!(restored(&|name| (name != "memory").then(|| files[name].clone())).is_none());
        assert!(restored(&|name| Some(files[name].replacen("55", "56", 1))).is_none());

        // A mask for a byte the file does not bring, or one that owns all
        // of it or nothing, is no mask of a byte owned in part.
        for (address, bits) in [(0, "0F"), (30, "FF"), (30, "00"), (30, "xx"), (99, "0F")] {
            let mut record = record.clone();
            let images = &mut record.differential.as_mut().expect("a record").images;
            images.get_mut("object-3").expect("the file").partial = vec![(address, bits.to_owned())];

            let state = DeviceProgrammingState::from_record(&record, |_| None, |name| files.get(name).cloned());

            assert!(state.differential.is_none(), "{address} {bits}");
        }

        // A state without a record names no files.
        assert!(DeviceProgrammingState::default().image_files().is_empty());
        assert_eq!(DeviceProgrammingState::default().to_record().differential, None);
    }
}
