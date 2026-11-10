use crate::location::ResourceLocation;

/// An image operation that the image's current contents do not permit.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ImageError {
    #[error("segment data has {data} bytes but its mask has {mask}")]
    LengthMismatch { data: usize, mask: usize },

    /// Byte-level validity operations need a mask; an unmasked segment is
    /// fully defined and has none to change.
    #[error("segment at {location:?} has no byte mask")]
    Unmasked { location: ResourceLocation },

    #[error("{length} bytes at {address:#X} lie outside the segment at {location:?}")]
    OutOfRange { location: ResourceLocation, address: u32, length: usize },

    #[error("a segment at {location:?} overlaps an existing segment")]
    Overlap { location: ResourceLocation },

    /// An empty segment is never stored, so there is nothing to return.
    #[error("cannot add an empty segment at {location:?}")]
    Empty { location: ResourceLocation },
}
