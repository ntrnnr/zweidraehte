//! Factory image data used for building and programming a device.
//!
//! A hardware relation may write the image its devices are shipped with,
//! and the checksums a device reports while it still holds that image. A
//! download uses both:
//!
//! - building takes the image as the background of the properties and
//!   tables it builds, where it would otherwise start from zeros;
//! - a master reset that returns a device to its factory data makes the
//!   device hold the image again. Once the checksums prove that, the
//!   download leaves out what the device already has.
//!
//! Leaving a write out is only ever an optimization: a proof that does not
//! hold costs the writes and nothing else.
//!
//! # Encoding
//!
//! The image is a raw DEFLATE stream of this little-endian layout:
//!
//! ```text
//! u32  format, 0001_0001h
//! i32  number of segments, each:
//!   u32  address space     u16  object     u16  property     u32  start
//!   u32  size              u8   flags (bit 1: a mask follows the data)
//!   size bytes of data, then size bytes of mask where flagged
//! ```
//!
//! The checksums are not compressed:
//!
//! ```text
//! u32  format, 0001_0001h
//! u32  kind: 1 segment checksums by interface object, 3 property values
//! i32  number of entries
//! ```
//!
//! An entry of kind 1 is an object index (`u8`), a row count (`i32`) and
//! per row whether the device protects the segment (`u8`) and its checksum
//! (`u16`). Older tools wrote two more octets per row; nothing marks which
//! form a file has, so the length decides.

use std::fmt;

use crate::image::{Image, Segment};
use crate::load::{DownloadStamp, ObjectStamp, SegmentStamp};
use crate::location::{AddressSpace, ResourceLocation};

/// The format number both encodings start with.
const FORMAT: u32 = 0x0001_0001;
/// No product ships megabytes of factory data; a stream that inflates to
/// more than this is refused instead of filling memory.
const LARGEST_IMAGE: usize = 64 * 1024 * 1024;

/// Factory data for a device running this application program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactoryImage {
    pub image: Image,
    pub proof: FactoryProof,
}

/// How a device shows that it holds its factory image.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FactoryProof {
    /// The product names nothing to check: a device reset to its factory
    /// data is taken to hold the image.
    None,
    /// The checksums of the device's protected memory segments.
    Checksums(DownloadStamp),
    /// The values of some resources.
    Values(Vec<(ResourceLocation, Vec<u8>)>),
    /// A proof that cannot be checked against a device, so it never holds.
    Unverifiable,
}

/// The factory data one master reset returns a device to: a reset of the
/// parameters brings back everything but the group object table, a reset
/// of the links brings back that table, and a reset of both brings back
/// all of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restored {
    /// How the device shows that it holds the data.
    pub proof: FactoryProof,
    /// Contents restored by the factory reset.
    pub segments: Vec<Segment>,
}

/// Why a factory image could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactoryImageError(String);

impl fmt::Display for FactoryImageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for FactoryImageError {}

impl FactoryImage {
    /// Read a factory image from the compressed image and the checksums a
    /// hardware relation writes. Without checksums, or with empty ones,
    /// the image needs no proof.
    pub fn decode(loaded_image: &[u8], check_sums: Option<&[u8]>) -> Result<Self, FactoryImageError> {
        let inflated = miniz_oxide::inflate::decompress_to_vec_with_limit(loaded_image, LARGEST_IMAGE)
            .map_err(|error| FactoryImageError(format!("the factory image does not inflate: {error}")))?;
        let image = image(&mut Reader::new(&inflated))?;

        let proof = match check_sums {
            None | Some([]) => FactoryProof::None,
            Some(check_sums) => proof(check_sums)?,
        };

        Ok(Self { image, proof })
    }
}

// ================================================================================
// The image
// ================================================================================

fn image(reader: &mut Reader<'_>) -> Result<Image, FactoryImageError> {
    if reader.u32()? != FORMAT {
        return Err(FactoryImageError("the factory image has an unknown format".into()));
    }

    let mut image = Image::new();

    for _ in 0..reader.count()? {
        let location = location(reader)?;
        let size = reader.u32()? as usize;
        let flags = reader.u8()?;

        // The data is there whatever the flags say; only the mask is
        // optional.
        let data = reader.bytes(size)?.to_vec();

        let mask = if size != 0 && flags & 2 != 0 { Some(reader.bytes(size)?.to_vec()) } else { None };

        // A location in a space this engine does not know matches nothing
        // a download builds or writes.
        let Some(location) = location else { continue };

        let segment = Segment::new(location, data, mask).expect("data and mask have one size");
        image.add(segment).map_err(|error| FactoryImageError(format!("the factory image overlaps itself: {error}")))?;
    }

    Ok(image)
}

/// A location as both encodings write it: space, object, property, start.
/// A location addressed by object type keeps the occurrence in the top
/// octet of its start.
fn location(reader: &mut Reader<'_>) -> Result<Option<ResourceLocation>, FactoryImageError> {
    let space = reader.u32()?;
    let object = reader.u16()?;
    let property = reader.u16()?;
    let start = reader.u32()?;
    let (occurrence, low) = ((start >> 24) as u16, start & 0x00FF_FFFF);

    Ok(Some(match space {
        1 | 2 => ResourceLocation::standard_memory(start),
        3 => ResourceLocation::memory(AddressSpace::UserMemory, start),
        4 => ResourceLocation::system_property(object, property, start),
        5 => ResourceLocation::app_property(object, property, start),
        6 => ResourceLocation::memory(AddressSpace::LcSlaveMemory, start),
        7 => ResourceLocation::memory(AddressSpace::LcFilterMemory, start),
        11 => ResourceLocation::property(object, occurrence, property, low),
        12 => ResourceLocation::relative_memory(object, start),
        13 => ResourceLocation::relative_memory_by_object_type(object, occurrence, low),
        _ => return Ok(None),
    }))
}

// ================================================================================
// The proof
// ================================================================================

fn proof(check_sums: &[u8]) -> Result<FactoryProof, FactoryImageError> {
    let mut reader = Reader::new(check_sums);
    if reader.u32()? != FORMAT {
        return Err(FactoryImageError("the factory checksums have an unknown format".into()));
    }

    match reader.u32()? {
        1 => {
            let objects = reader.count()?;

            // Three octets a row, or five as older tools wrote them. A
            // length only the longer rows explain decides for them; a
            // length both explain is read as the shorter rows first.
            let rows = check_sums.len() as i64 - 12 - 5 * objects as i64;
            let long_rows = rows % 3 != 0 && rows % 5 == 0;
            let start = reader.clone();
            match checksums(&mut reader, objects, long_rows) {
                Err(_) if !long_rows && rows % 5 == 0 => checksums(&mut start.clone(), objects, true),
                read => read,
            }
            .map(|objects| FactoryProof::Checksums(DownloadStamp { objects }))
        }
        3 => {
            let mut values = Vec::new();
            for _ in 0..reader.count()? {
                let location = location(&mut reader)?;
                let length = reader.count()?;
                let value = reader.bytes(length)?.to_vec();

                // A value at a location this engine cannot read is one it
                // cannot check.
                let Some(location) = location else { return Ok(FactoryProof::Unverifiable) };

                values.push((location, value));
            }

            Ok(FactoryProof::Values(values))
        }
        // No proof at all, and the proof of a device that is not loaded by
        // a procedure.
        0 | 6 => Ok(FactoryProof::Unverifiable),
        kind => Err(FactoryImageError(format!("the factory checksums are of unknown kind {kind}"))),
    }
}

fn checksums(reader: &mut Reader<'_>, objects: usize, long_rows: bool) -> Result<Vec<ObjectStamp>, FactoryImageError> {
    (0..objects)
        .map(|_| {
            let object_index = reader.u8()?;
            let segments = (0..reader.count()?)
                .map(|_| {
                    let protected = reader.u8()? != 0;
                    let checksum = reader.u16()?;

                    if long_rows {
                        reader.u16()?;
                    }

                    Ok(SegmentStamp { protected, checksum })
                })
                .collect::<Result<_, FactoryImageError>>()?;

            Ok(ObjectStamp { object_index, segments })
        })
        .collect()
}

// ================================================================================
// Reading
// ================================================================================

/// A little-endian reader that reports a short input instead of panicking.
#[derive(Clone)]
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    fn bytes(&mut self, length: usize) -> Result<&'a [u8], FactoryImageError> {
        let (taken, rest) = self
            .rest
            .split_at_checked(length)
            .ok_or_else(|| FactoryImageError("the factory data ends before its contents do".into()))?;

        self.rest = rest;

        Ok(taken)
    }

    fn u8(&mut self) -> Result<u8, FactoryImageError> {
        Ok(self.bytes(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, FactoryImageError> {
        Ok(u16::from_le_bytes(self.bytes(2)?.try_into().expect("two bytes were taken")))
    }

    fn u32(&mut self) -> Result<u32, FactoryImageError> {
        Ok(u32::from_le_bytes(self.bytes(4)?.try_into().expect("four bytes were taken")))
    }

    /// A signed count, which no well-formed file writes negative.
    fn count(&mut self) -> Result<usize, FactoryImageError> {
        usize::try_from(self.u32()? as i32)
            .map_err(|_| FactoryImageError("the factory data has a negative count".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deflated(bytes: &[u8]) -> Vec<u8> {
        miniz_oxide::deflate::compress_to_vec(bytes, 6)
    }

    /// One segment as the image encoding writes it.
    fn segment(space: u32, object: u16, property: u16, start: u32, data: &[u8], mask: Option<&[u8]>) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(space.to_le_bytes());
        bytes.extend(object.to_le_bytes());
        bytes.extend(property.to_le_bytes());
        bytes.extend(start.to_le_bytes());
        bytes.extend((data.len() as u32).to_le_bytes());
        bytes.push(if mask.is_some() { 3 } else { 1 });
        bytes.extend(data);
        bytes.extend(mask.unwrap_or_default());

        bytes
    }

    fn encoded(segments: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = FORMAT.to_le_bytes().to_vec();
        bytes.extend((segments.len() as u32).to_le_bytes());
        bytes.extend(segments.concat());
        deflated(&bytes)
    }

    #[test]
    fn an_image_names_its_segments_by_space_object_and_start() {
        let image = encoded(&[
            segment(5, 2, 208, 0, &[1, 2, 3], Some(&[0xFF, 0xFF, 0])),
            segment(12, 4, 0, 16, &[9; 4], None),
            // The occurrence of an object type sits above the start.
            segment(11, 6, 51, 0x0200_0001, &[7], None),
            // An address space of another tool generation is passed over.
            segment(99, 0, 0, 0, &[1], None),
        ]);

        let factory = FactoryImage::decode(&image, None).unwrap();
        assert_eq!(factory.proof, FactoryProof::None);

        let segments: Vec<_> =
            factory.image.iter().map(|segment| (*segment.location(), segment.data(), segment.mask())).collect();

        assert_eq!(segments.len(), 3);
        assert!(segments.contains(&(
            ResourceLocation::app_property(2, 208, 0),
            &[1, 2, 3][..],
            Some(&[0xFF, 0xFF, 0][..])
        )));
        assert!(segments.contains(&(ResourceLocation::relative_memory(4, 16), &[9; 4][..], None)));
        assert!(segments.contains(&(ResourceLocation::property(6, 2, 51, 1), &[7][..], None)));
    }

    #[test]
    fn checksums_are_read_in_the_row_width_their_length_explains() {
        // Object 3 with a protected and an unprotected segment.
        let rows = |extra: &[u8]| {
            let mut bytes = FORMAT.to_le_bytes().to_vec();
            bytes.extend(1u32.to_le_bytes());
            bytes.extend(1u32.to_le_bytes());
            bytes.push(3);
            bytes.extend(2u32.to_le_bytes());

            for (protected, checksum) in [(1u8, 0x1D5Fu16), (0, 0)] {
                bytes.push(protected);
                bytes.extend(checksum.to_le_bytes());
                bytes.extend(extra);
            }

            bytes
        };
        let stamp = FactoryProof::Checksums(DownloadStamp {
            objects: vec![ObjectStamp {
                object_index: 3,
                segments: vec![SegmentStamp { protected: true, checksum: 0x1D5F }, SegmentStamp {
                    protected: false,
                    checksum: 0,
                }],
            }],
        });
        let image = encoded(&[]);

        for check_sums in [rows(&[]), rows(&[0xAA, 0xBB])] {
            assert_eq!(FactoryImage::decode(&image, Some(&check_sums)).unwrap().proof, stamp);
        }
    }

    #[test]
    fn empty_checksums_ask_for_no_proof_and_unknown_ones_never_hold() {
        let image = encoded(&[]);

        assert_eq!(FactoryImage::decode(&image, Some(&[])).unwrap().proof, FactoryProof::None);

        let mut none = FORMAT.to_le_bytes().to_vec();
        none.extend(0u32.to_le_bytes());

        assert_eq!(FactoryImage::decode(&image, Some(&none)).unwrap().proof, FactoryProof::Unverifiable);
    }

    #[test]
    fn data_that_ends_early_is_refused() {
        let mut bytes = FORMAT.to_le_bytes().to_vec();
        bytes.extend(1u32.to_le_bytes());
        bytes.extend(&segment(5, 2, 208, 0, &[1, 2, 3], None)[..18]);

        assert!(FactoryImage::decode(&deflated(&bytes), None).is_err());
        assert!(FactoryImage::decode(b"not deflate", None).is_err());
    }
}
