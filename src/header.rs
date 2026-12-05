//! RPF9 plaintext header parsing and serialization.

use crate::error::{Error, Result};
use crate::{HEADER_SIZE, MAGIC};

/// A parsed RPF9 header.
///
/// The header is plaintext and 64 bytes long. The names follow the format
/// write-ups in `forge9` and `vicerpf`: `payload_start` is the end of the TOC,
/// `split` is the TOC end (start of the trailer), and the 16-bit pair at
/// `0x20` is the column count, not a version.
#[derive(Clone, Copy, Debug)]
pub struct Header {
    /// Offset of the header in the buffer. Not encoded.
    pub at: usize,
    /// End of the encrypted TOC / start of the data region.
    pub payload_start: u32,
    /// TOC end (start of the trailer). Also called `toc_end`.
    pub split: u32,
    /// Length of the block after the last entry.
    pub trailer_size: u32,
    /// Archive id.
    pub id: u64,
    /// `(generation << 16) | chunk_directory_length` at `0x18`.
    pub gen_word: u32,
    /// Length in bytes of TOC section B.
    pub chunk_data_len: u32,
    /// Number of column descriptors in the TOC.
    pub columns: u16,
    /// Number of trailer columns (the last descriptors).
    pub trailer_columns: u16,
    /// Declared entry count, directories included.
    pub entry_count: u32,
    /// Archive class / build-metadata word at `0x28`.
    pub class: u32,
    /// Width in bytes of a column index (1, 2 or 4).
    pub index_width: u8,
    /// Layout flags at `0x2D`. Bit 0 means 16-byte-aligned sections.
    pub section_flags: u8,
    /// TOC cipher descriptor at `0x2E`: `>> 1` selects the key, bit 0 the stream mode.
    pub crypt: u8,
    /// Bytes of section B after the signature chunk.
    pub digest_len: u32,
    /// Unparsed tail `0x34..0x40`.
    pub reserved: [u8; 12],
}

impl Header {
    /// Parses a header at `at`.
    ///
    /// ```
    /// let mut data = [0u8; 0x80];
    /// data[..4].copy_from_slice(b"9FPR");
    /// data[4..8].copy_from_slice(&0x80u32.to_le_bytes());
    /// data[8..12].copy_from_slice(&0x40u32.to_le_bytes());
    /// let header = rpf9::Header::parse(&data, 0)?;
    /// assert_eq!(header.payload_start, 0x80);
    /// assert_eq!(header.toc_end(), 0x40);
    /// # Ok::<(), rpf9::Error>(())
    /// ```
    pub fn parse(data: &[u8], at: usize) -> Result<Self> {
        let end = at
            .checked_add(HEADER_SIZE)
            .filter(|&end| end <= data.len())
            .ok_or(Error::InvalidHeader {
                at,
                reason: "truncated header",
            })?;
        let h = &data[at..end];
        if !h.starts_with(&MAGIC) {
            return Err(Error::InvalidHeader {
                at,
                reason: "bad magic",
            });
        }

        let payload_start = u32::from_le_bytes(h[0x04..0x08].try_into().unwrap());
        let split = u32::from_le_bytes(h[0x08..0x0C].try_into().unwrap());

        if (payload_start as usize) < HEADER_SIZE {
            return Err(Error::InvalidHeader {
                at,
                reason: "payload start below 0x40",
            });
        }
        if (split as usize) < HEADER_SIZE || split > payload_start {
            return Err(Error::InvalidHeader {
                at,
                reason: "TOC end outside the header/TOC range",
            });
        }
        if at
            .checked_add(payload_start as usize)
            .is_none_or(|end| end > data.len())
        {
            return Err(Error::InvalidHeader {
                at,
                reason: "payload start past buffer",
            });
        }

        let gen_word = u32::from_le_bytes(h[0x18..0x1C].try_into().unwrap());
        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&h[0x34..0x40]);

        Ok(Self {
            at,
            payload_start,
            split,
            trailer_size: u32::from_le_bytes(h[0x0C..0x10].try_into().unwrap()),
            id: u64::from_le_bytes(h[0x10..0x18].try_into().unwrap()),
            gen_word,
            chunk_data_len: u32::from_le_bytes(h[0x1C..0x20].try_into().unwrap()),
            columns: u16::from_le_bytes(h[0x20..0x22].try_into().unwrap()),
            trailer_columns: u16::from_le_bytes(h[0x22..0x24].try_into().unwrap()),
            entry_count: u32::from_le_bytes(h[0x24..0x28].try_into().unwrap()),
            class: u32::from_le_bytes(h[0x28..0x2C].try_into().unwrap()),
            index_width: h[0x2C],
            section_flags: h[0x2D],
            crypt: h[0x2E],
            digest_len: u32::from_le_bytes(h[0x30..0x34].try_into().unwrap()),
            reserved,
        })
    }

    /// A zeroed header template with valid size fields.
    ///
    /// ```
    /// let header = rpf9::Header::empty();
    /// assert_eq!(header.payload_start, 0x40);
    /// assert_eq!(header.index_width, 1);
    /// ```
    pub fn empty() -> Self {
        Self {
            at: 0,
            payload_start: HEADER_SIZE as u32,
            split: HEADER_SIZE as u32,
            trailer_size: 0,
            id: 0,
            gen_word: 0,
            chunk_data_len: 0,
            columns: 0,
            trailer_columns: 0,
            entry_count: 0,
            class: 0,
            index_width: 1,
            section_flags: 1,
            crypt: 0,
            digest_len: 0,
            reserved: [0; 12],
        }
    }

    /// Number of 8-byte chunk-directory records in section A.
    ///
    /// ```
    /// assert_eq!(rpf9::Header::empty().chunk_dir_len(), 0);
    /// ```
    pub fn chunk_dir_len(&self) -> usize {
        (self.gen_word >> 16) as usize
    }

    /// Constant low 16 bits of the `0x18` word (`0x7A00` in retail archives).
    ///
    /// ```
    /// assert_eq!(rpf9::Header::empty().gen_magic(), 0);
    /// ```
    pub fn gen_magic(&self) -> u16 {
        self.gen_word as u16
    }

    /// End of the TOC (start of the trailer).
    ///
    /// ```
    /// assert_eq!(rpf9::Header::empty().toc_end(), 0x40);
    /// ```
    pub fn toc_end(&self) -> u32 {
        self.split
    }

    /// Serializes the header to its 64-byte representation.
    ///
    /// ```
    /// let header = rpf9::Header::empty();
    /// let bytes = header.to_bytes();
    /// assert_eq!(&bytes[..4], b"9FPR");
    /// assert_eq!(rpf9::Header::parse(&bytes, 0)?.payload_start, 0x40);
    /// # Ok::<(), rpf9::Error>(())
    /// ```
    pub fn to_bytes(&self) -> [u8; HEADER_SIZE] {
        let mut bytes = [0u8; HEADER_SIZE];
        bytes[..4].copy_from_slice(&MAGIC);
        bytes[0x04..0x08].copy_from_slice(&self.payload_start.to_le_bytes());
        bytes[0x08..0x0C].copy_from_slice(&self.split.to_le_bytes());
        bytes[0x0C..0x10].copy_from_slice(&self.trailer_size.to_le_bytes());
        bytes[0x10..0x18].copy_from_slice(&self.id.to_le_bytes());
        bytes[0x18..0x1C].copy_from_slice(&self.gen_word.to_le_bytes());
        bytes[0x1C..0x20].copy_from_slice(&self.chunk_data_len.to_le_bytes());
        bytes[0x20..0x22].copy_from_slice(&self.columns.to_le_bytes());
        bytes[0x22..0x24].copy_from_slice(&self.trailer_columns.to_le_bytes());
        bytes[0x24..0x28].copy_from_slice(&self.entry_count.to_le_bytes());
        bytes[0x28..0x2C].copy_from_slice(&self.class.to_le_bytes());
        bytes[0x2C] = self.index_width;
        bytes[0x2D] = self.section_flags;
        bytes[0x2E] = self.crypt;
        bytes[0x30..0x34].copy_from_slice(&self.digest_len.to_le_bytes());
        bytes[0x34..0x40].copy_from_slice(&self.reserved);
        bytes
    }

    /// Writes the 64-byte header to `out`.
    ///
    /// ```
    /// let header = rpf9::Header::empty();
    /// let mut out = Vec::new();
    /// header.write_to(&mut out)?;
    /// assert_eq!(out.len(), 0x40);
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn write_to<W: std::io::Write>(&self, out: &mut W) -> std::io::Result<()> {
        out.write_all(&self.to_bytes())
    }


}
