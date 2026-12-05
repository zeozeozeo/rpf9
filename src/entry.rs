//! RPF9 entry records and TOC column store.
//!
//! The decrypted TOC is a column store: a directory of 24-byte descriptors
//! names each column by a 64-bit id and gives its count, offset and stride.
//! Entries are rows of the location column; names, chunk tables and the file
//! cipher live in separate columns. The layouts here follow the public format
//! write-ups in `forge9` (MIT) and `vicerpf` (MIT).

use crate::error::{Error, Result};
use crate::header::Header;

/// 24-byte location record of the main file/resource section.
pub const RECORD: usize = 24;
/// 20-byte compact location record used by nested content archives.
pub const COMPACT_RECORD: usize = 20;
/// Compact payloads start 16 bytes after their location.
pub const COMPACT_PREFIX: u64 = 16;

/// The graph-header magic recovered in some archives.
pub const GRAPH_MAGIC: [u8; 16] = [
    0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x89, 0x09, 0xc5, 0xf2, 0xfa, 0x0d, 0xf7, 0x33,
];

/// Column id of the 24-byte location/record column.
pub const COL_LOC: u64 = 0x33f7_0dfa_f2c5_0989;
/// Column id of the 20-byte compact location/record column.
pub const COL_LOC_RSC: u64 = 0xba18_0afb_232d_1b4b;
/// Alternate 16-byte location column.
pub const COL_LOC_ALT: u64 = 0x4eaa_16dd_8299_95bc;
/// Column id of the per-entry 64-bit name hash (MurmurHash3 x64_128, low half).
pub const COL_NAME64: u64 = 0x73bc_b72d_ce74_f11f;
/// Column id of the per-entry 32-bit joaat of the name.
pub const COL_NAME32: u64 = 0xb707_6b62_45d3_5fb5;
/// Column id of the per-entry chunk table.
pub const COL_CHUNKS: u64 = 0xe0c1_2d7a_5d48_84c5;
/// Column id of the per-entry file cipher descriptor.
pub const COL_CIPHER: u64 = 0x2860_30a3_58a7_89fb;
/// Trailer column id of the per-entry 64-bit digest.
pub const COL_DIGEST: u64 = 0xb6f5_bdb2_c66d_a2e9;
/// Trailer array columns of `{ u32 rel, u32 count }` values.
pub const COL_ARRAYS: [u64; 6] = [
    0x14bb_5ee5_d9f2_9ca6,
    0x14dc_da11_3546_fb3e,
    0x2455_5172_ac4a_2929,
    0x97c2_7d97_4803_ffec,
    0xd07a_10f0_4686_160d,
    0xf87f_70b4_5142_a585,
];
/// Trailer column of `{ u32, u32 rel, u32 count }` u32 arrays.
pub const COL_ARRAY_12: u64 = 0xea2e_6490_2a50_e4b8;

const COLUMN_IDS: [u64; 8] = [
    COL_LOC,
    COL_NAME32,
    COL_LOC_RSC,
    COL_NAME64,
    COL_CHUNKS,
    0xb6f5_bdb2_c66d_a2e9,
    COL_CIPHER,
    0x9045_6c0f_bc4d_5746,
];

/// One chunk of a resource/file chunk table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chunk {
    /// Stored bytes in the archive.
    pub stored: u32,
    /// Padding after the stored bytes.
    pub pad: u32,
    /// Decoded bytes.
    pub size: u32,
    /// 0 = stored, 3 = zlib.
    pub codec: u8,
}

/// The AES-CTR file cipher descriptor from the cipher column.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cipher {
    /// Key id of the file-data cipher.
    pub key: u32,
    /// AES-CTR initial counter.
    pub iv: [u8; 16],
    /// `head`, `enc`, `skip`, `tail` of the striped CTR stream.
    pub stripes: [u64; 4],
}

/// One raw trailer-column value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrailerValue {
    /// Trailer column id.
    pub id: u64,
    /// Raw value bytes, or the resolved array bytes.
    pub bytes: Vec<u8>,
}

/// One recovered file/resource entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Record index in the TOC.
    pub index: usize,
    /// Start of the stored payload, including any 16-byte compact/resource lead.
    pub offset: u64,
    /// Stored bytes: the payload as it sits in the archive.
    pub size: u64,
    /// Declared content length: inflated length, or unpadded length for raw payloads.
    pub decoded_size: Option<u64>,
    /// Compact records only: `+0x00` size-like word.
    pub size_hint: u32,
    /// Compact records only: `+0x10` opaque word.
    pub aux: u32,
    /// Flags word of a 24-byte location (type/deflate bytes included).
    pub flags: u32,
    /// File type index from the location, or `None` for type `0xFF`.
    pub type_byte: Option<u8>,
    /// Raw-deflate flag from the location.
    pub deflate: bool,
    /// joaat of the entry name, when the archive has the name column.
    pub name_hash: Option<u32>,
    /// MurmurHash3 x64_128 low half of the entry name, when present.
    pub name_hash64: Option<u64>,
    /// Chunk-table format: 0 (no table), 2, 3 or 4.
    pub chunk_fmt: u8,
    /// Chunks of the payload, empty when the payload is stored as one blob.
    pub chunks: Vec<Chunk>,
    /// File cipher, when the payload is encrypted.
    pub cipher: Option<Cipher>,
    /// Bytes before the content (16 for resources and compact records).
    pub lead: u8,
    /// Trailer digest column `0xb6f5bdb2c66da2e9`, when present.
    pub digest: Option<u64>,
    /// Other trailer-column values: raw bytes or resolved array bytes.
    pub trailer: Vec<TrailerValue>,
    /// Up to 24 bytes of the location record.
    pub raw: [u8; 24],
}

impl Entry {
    /// Whether the payload starts with a zlib stream (ignoring the lead bytes).
    ///
    /// ```no_run
    /// # fn demo(data: &[u8]) -> rpf9::Result<()> {
    /// let rpf = rpf9::Rpf::parse(data)?;
    /// if let Some(entry) = rpf.entries().first() {
    ///     let _compressed = entry.is_zlib(rpf.data());
    /// }
    /// # Ok(()) }
    /// ```
    pub fn is_zlib(&self, data: &[u8]) -> bool {
        self.chunks.is_empty() && self.chunk_fmt == 0 && {
            let at = (self.offset + u64::from(self.lead)) as usize;
            data.get(at..).is_some_and(zlib_head)
        }
    }

}

/// True if `data` starts with a zlib stream header. RPF9 zlib parts start `0x78`.
pub(crate) fn zlib_head(data: &[u8]) -> bool {
    data.len() >= 2 && data[0] == 0x78 && u16::from_be_bytes([data[0], data[1]]) % 31 == 0
}

pub(crate) fn has_graph_magic(plain: &[u8]) -> bool {
    plain.windows(GRAPH_MAGIC.len()).any(|w| w == GRAPH_MAGIC)
}

#[inline]
fn align(x: usize, a: usize) -> usize {
    if a == 0 {
        x
    } else {
        x.div_ceil(a) * a
    }
}

#[inline]
fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

#[inline]
fn quad(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

/// Decodes a 24-byte location into `(offset, flags, stored, decoded, type, deflate)`.
fn decode_record(bytes: &[u8]) -> Option<(u64, u32, u64, u64, Option<u8>, bool)> {
    if bytes.len() < RECORD {
        return None;
    }
    let loc = quad(bytes, 0);
    let stored_units = quad(bytes, 8);
    let units = loc & 0x00ff_ffff_ffff;
    if units == 0 || stored_units == 0 {
        return None;
    }
    let flags = (loc >> 32) as u32;
    let ty = ((loc >> 40) & 0xff) as u8;
    let deflate = ((loc >> 48) & 0xff) != 0;
    Some((
        units << 4,
        flags,
        (stored_units & 0x00ff_ffff_ffff) << 4,
        quad(bytes, 16) & 0x000f_ffff_ffff_ffff,
        (ty != 0xff).then_some(ty),
        deflate,
    ))
}

fn decode_compact(bytes: &[u8]) -> Option<(u64, u64, [u32; 5])> {
    if bytes.len() < COMPACT_RECORD {
        return None;
    }
    let w: [u32; 5] = std::array::from_fn(|i| word(bytes, i * 4));
    let blocks = u64::from(w[2]);
    let units = u64::from(w[3]);
    if blocks == 0 || units == 0 {
        return None;
    }
    Some((units * 16, blocks * 16, w))
}

/// Decodes a wide record (stride >= 32): `{u64 offset_units, u64 flags, u64 stored_units, u64 decoded}`.
fn decode_wide(bytes: &[u8], stride: usize) -> Option<(u64, u32, u64, u64, Option<u8>, bool)> {
    if bytes.len() < stride || stride < 32 {
        return None;
    }
    let units = quad(bytes, 0);
    let flags = quad(bytes, 8) as u32;
    let stored = quad(bytes, 16);
    if units == 0 || stored == 0 {
        return None;
    }
    Some((
        units * 16,
        flags,
        stored * 16,
        quad(bytes, 24),
        None,
        false,
    ))
}

/// One column descriptor.
#[derive(Clone, Copy, Debug)]
struct Column {
    id: u64,
    count: u32,
    offset: u32,
    stride: u16,
}

#[derive(Debug)]
struct Sections {
    idx: usize,
    data: usize,
    cols: Vec<Column>,
    toc_end: usize,
    tidx: usize,
    tdata: usize,
    ntr: usize,
    w: usize,
}

/// Computes the section offsets from the header and parses the column directory.
fn sections(header: &Header, plain: &[u8]) -> Option<Sections> {
    let ncol = header.columns as usize;
    let ntr = header.trailer_columns as usize;
    let count = header.entry_count as usize;
    let w = header.index_width as usize;
    if ncol == 0 || ntr > ncol || !matches!(w, 1 | 2 | 4) || header.section_flags & 1 == 0 {
        return None;
    }
    let toc_end = header.toc_end() as usize;
    if toc_end > plain.len() || header.payload_start as usize > plain.len() {
        return None;
    }
    let a_end = 0x40usize.checked_add(align(header.chunk_dir_len() * 8, 16))?;
    let desc = a_end.checked_add(header.chunk_data_len as usize)?;
    let desc = align(desc, 16);
    let idx = desc.checked_add(ncol * 24)?;
    let idx = align(idx, w);
    let data = idx.checked_add((ncol - ntr) * count * w)?;
    let data = align(data, 8);
    if desc < 0x40 || desc + ncol * 24 > toc_end || idx > toc_end || data > toc_end {
        return None;
    }
    let mut cols = Vec::with_capacity(ncol);
    for j in 0..ncol {
        let o = desc + j * 24;
        let id = quad(plain, o);
        let count = word(plain, o + 8);
        let offset = word(plain, o + 12);
        let stride = u16::from_le_bytes(plain[o + 16..o + 18].try_into().unwrap());
        if stride == 0 {
            return None;
        }
        cols.push(Column {
            id,
            count,
            offset,
            stride,
        });
    }
    let tidx = align(toc_end, w);
    let tdata = align(tidx.checked_add(ntr * count * w)?, 8);
    Some(Sections {
        idx,
        data,
        cols,
        toc_end,
        tidx,
        tdata,
        ntr,
        w,
    })
}

impl Sections {
    fn find(&self, id: u64) -> Option<usize> {
        self.cols.iter().position(|c| c.id == id)
    }

    fn value_addr(&self, plain: &[u8], header: &Header, entry: usize, j: usize) -> Option<usize> {
        let nmain = self.cols.len() - header.trailer_columns as usize;
        if j >= nmain {
            return None;
        }
        let o = self.idx.checked_add((entry * nmain + j) * self.w)?;
        let index = read_index(plain, o, self.w)?;
        if index == null_index(self.w) {
            return None;
        }
        let col = &self.cols[j];
        if index >= col.count as usize {
            return None;
        }
        let at = self
            .data
            .checked_add(col.offset as usize)?
            .checked_add(index * col.stride as usize)?;
        (at + col.stride as usize <= self.toc_end).then_some(at)
    }

    fn trailer_value_addr(&self, plain: &[u8], entry: usize, j: usize) -> Option<usize> {
        if self.ntr == 0 || j >= self.cols.len() {
            return None;
        }
        let jj = j + self.ntr - self.cols.len();
        let o = self.tidx.checked_add((entry * self.ntr + jj) * self.w)?;
        let index = read_index(plain, o, self.w)?;
        if index == null_index(self.w) {
            return None;
        }
        let col = &self.cols[j];
        if index >= col.count as usize {
            return None;
        }
        let at = self
            .tdata
            .checked_add(col.offset as usize)?
            .checked_add(index * col.stride as usize)?;
        (at + col.stride as usize <= plain.len()).then_some(at)
    }
}

fn read_index(plain: &[u8], at: usize, w: usize) -> Option<usize> {
    Some(match w {
        1 => *plain.get(at)? as usize,
        2 => u16::from_le_bytes(plain.get(at..at + 2)?.try_into().unwrap()) as usize,
        _ => word(plain, at) as usize,
    })
}

fn null_index(w: usize) -> usize {
    if w == 4 {
        u32::MAX as usize
    } else {
        (1usize << (8 * w)) - 1
    }
}

fn array_bytes(plain: &[u8], at: usize, id: u64) -> Option<Vec<u8>> {
    let (rel, count, elem) = if id == COL_ARRAY_12 {
        (word(plain, at + 4) as usize, word(plain, at + 8) as usize, 4usize)
    } else {
        let rel = word(plain, at) as usize;
        let word4 = word(plain, at + 4);
        if id == 0x97c2_7d97_4803_ffec {
            let elem = (word4 >> 29) as usize;
            (rel, (word4 & 0x1fff_ffff) as usize, elem)
        } else if id == 0x14bb_5ee5_d9f2_9ca6 {
            (rel, word4 as usize, 8usize)
        } else {
            (rel, word4 as usize, 4usize)
        }
    };
    if elem == 0 {
        return None;
    }
    let start = at.checked_add(rel)?;
    let len = count.checked_mul(elem)?;
    plain.get(start..start.checked_add(len)?).map(<[u8]>::to_vec)
}

/// Parses the TOC column store. Returns `None` when the plaintext is not a
/// well-formed column store for this header.
pub(crate) fn parse_columns(plain: &[u8], header: &Header, archive_len: u64) -> Option<Vec<Entry>> {
    let sections = sections(header, plain)?;
    let loc = sections.find(COL_LOC);
    let rsc = sections.find(COL_LOC_RSC);
    let alt = sections.find(COL_LOC_ALT);
    if loc.is_none() && rsc.is_none() && alt.is_none() {
        return None;
    }
    let name64 = sections.find(COL_NAME64);
    let name32 = sections.find(COL_NAME32);
    let chunks = sections.find(COL_CHUNKS);
    let cipher = sections.find(COL_CIPHER);
    let count = header.entry_count as usize;
    let mut entries = Vec::with_capacity(count);

    for index in 0..count {
        let mut location = None;
        for col in [rsc, loc, alt].into_iter().flatten() {
            if let Some(at) = sections.value_addr(plain, header, index, col) {
                location = Some((col, at));
                break;
            }
        }
        let Some((col, at)) = location else {
            continue;
        };
        let stride = sections.cols[col].stride as usize;
        let raw_slice = &plain[at..at + stride.min(RECORD)];
        let mut raw = [0u8; RECORD];
        raw[..raw_slice.len()].copy_from_slice(raw_slice);

        let (offset, stored, decoded, ty, deflate, lead, flags) = if col == rsc.unwrap_or(usize::MAX) {
            let virt = (word(plain, at) & 0x7fff_fff0) as u64;
            (
                u64::from(word(plain, at + 12)) << 4,
                u64::from(word(plain, at + 8)) << 4,
                Some(u64::from(word(plain, at + 4) & 0xffff_fff0) + virt),
                (plain[at + 0x10] != 0xff).then_some(plain[at + 0x10]),
                plain[at + 0x11] != 0,
                16,
                0,
            )
        } else if col == alt.unwrap_or(usize::MAX) {
            (
                u64::from(word(plain, at + 4)) << 4,
                u64::from(word(plain, at)) << 4,
                Some(quad(plain, at + 8) & 0xffff_ffff_ffff),
                (plain[at + 0x0e] != 0xff).then_some(plain[at + 0x0e]),
                plain[at + 0x0f] != 0,
                0,
                0,
            )
        } else {
            let Some((offset, flags, stored, decoded, ty, deflate)) = decode_record(&plain[at..]) else {
                continue;
            };
            (offset, stored, Some(decoded), ty, deflate, 0, flags)
        };
        if stored == 0 || offset.checked_add(stored).is_none_or(|end| end > archive_len) {
            continue;
        }
        if offset < 0x40 {
            continue;
        }

        let chunk = chunks.and_then(|j| {
            let value = sections.value_addr(plain, header, index, j)?;
            let rel = word(plain, value) as usize;
            let count = u16::from_le_bytes(plain[value + 4..value + 6].try_into().ok()?) as usize;
            let fmt = *plain.get(value + 7)?;
            let table = value.checked_add(rel)?;
            if table + count * 8 > plain.len() {
                return None;
            }
            let mut out = Vec::with_capacity(count);
            for k in 0..count {
                out.push(chunk_desc(quad(plain, table + k * 8), fmt).ok()?);
            }
            Some((fmt, out))
        });

        let cipher = cipher.and_then(|j| {
            let value = sections.value_addr(plain, header, index, j)?;
            let key = word(plain, value);
            let alg = u16::from_le_bytes(plain[value + 4..value + 6].try_into().ok()?);
            if alg != 0x11 {
                return None;
            }
            let iv: [u8; 16] = plain[value + 6..value + 22].try_into().ok()?;
            let stripes: [u64; 4] = std::array::from_fn(|i| quad(plain, value + 0x18 + i * 8));
            Some(Cipher { key, iv, stripes })
        });

        let (chunk_fmt, chunk_list) = match chunk {
            Some((fmt, list)) => (fmt, list),
            None => (0, Vec::new()),
        };
        let name_hash = name32.and_then(|j| {
            sections
                .value_addr(plain, header, index, j)
                .map(|at| word(plain, at))
                .filter(|&h| h != 0)
        });
        let name_hash64 = name64.and_then(|j| {
            sections
                .value_addr(plain, header, index, j)
                .map(|at| quad(plain, at))
                .filter(|&h| h != 0)
        });

        let nmain = sections.cols.len() - sections.ntr;
        let mut digest = None;
        let mut trailer = Vec::new();
        for j in nmain..sections.cols.len() {
            let Some(at) = sections.trailer_value_addr(plain, index, j) else {
                continue;
            };
            let col = sections.cols[j];
            if col.id == COL_DIGEST && col.stride >= 8 {
                digest = Some(quad(plain, at));
            } else if COL_ARRAYS.contains(&col.id) || col.id == COL_ARRAY_12 {
                if let Some(bytes) = array_bytes(plain, at, col.id) {
                    trailer.push(TrailerValue { id: col.id, bytes });
                }
            } else {
                trailer.push(TrailerValue {
                    id: col.id,
                    bytes: plain[at..at + col.stride as usize].to_vec(),
                });
            }
        }

        entries.push(Entry {
            index,
            offset,
            size: stored,
            decoded_size: decoded,
            size_hint: 0,
            aux: 0,
            flags,
            type_byte: ty,
            deflate,
            name_hash,
            name_hash64,
            chunk_fmt,
            chunks: chunk_list,
            cipher,
            lead,
            digest,
            trailer,
            raw,
        });
    }
    Some(entries)
}

/// Decodes one chunk descriptor by the table's format byte.
pub(crate) fn chunk_desc(d: u64, fmt: u8) -> Result<Chunk> {
    let (lo, hi, top) = (d as u32, (d >> 32) as u32, (d >> 56) as u8);
    Ok(match fmt {
        2 => {
            let (pad, total) = ((hi >> 26) & 0xf, ((d >> 28) as u32) & 0xfff_fff0);
            let stored = total.checked_sub(pad).ok_or(Error::InvalidLayout {
                reason: "chunk pad exceeds total",
            })?;
            Chunk {
                stored,
                pad,
                size: (lo & 0xff_ffff) << 4,
                codec: top >> 6,
            }
        }
        3 => Chunk {
            stored: 0x10000 - ((d >> 16) as u32 & 0xffff),
            pad: (d >> 16) as u32 & 0xf,
            size: 0x10000 - (lo & 0xffff),
            codec: (top >> 4) & 3,
        },
        4 => {
            let (pad, total) = ((hi >> 20) & 0xf, ((d >> 24) as u32) & 0xfff_fff0);
            let stored = total.checked_sub(pad).ok_or(Error::InvalidLayout {
                reason: "chunk pad exceeds total",
            })?;
            Chunk {
                stored,
                pad,
                size: lo & 0xfff_ffff,
                codec: top & 3,
            }
        }
        _ => {
            return Err(Error::InvalidLayout {
                reason: "unknown chunk table format",
            })
        }
    })
}

/// `(count, offset, stride)` of a column descriptor.
fn column(plain: &[u8], id: u64) -> Option<(usize, usize, usize)> {
    let at = plain.windows(8).position(|w| w == id.to_le_bytes())?;
    let d = plain.get(at + 8..at + 24)?;
    Some((
        u32::from_le_bytes(d[0..4].try_into().unwrap()) as usize,
        u32::from_le_bytes(d[4..8].try_into().unwrap()) as usize,
        u64::from_le_bytes(d[8..16].try_into().unwrap()) as usize,
    ))
}

/// Finds the record table by scanning, used only when the column store is not
/// usable. Returns `(start, count, stride)`.
pub(crate) fn detect(plain: &[u8], data_start: u64, end: u64, declared: usize) -> Option<(usize, usize, usize)> {
    let (count, rec_off, stride) = column(plain, COL_LOC)
        .map_or((declared, 0, RECORD), |(n, off, s)| (n, off, s.max(RECORD)));
    if count == 0 || stride == 0 {
        return None;
    }
    let dir_end = COLUMN_IDS
        .iter()
        .filter_map(|id| plain.windows(8).position(|w| w == id.to_le_bytes()))
        .max()
        .map_or(0, |at| at + 24);
    let start_at = align(dir_end.saturating_add(rec_off), 8);
    let wide = stride > RECORD;
    let valid = |s: usize| {
        let mut spans = Vec::with_capacity(count);
        for i in 0..count {
            let at = s + i * stride;
            let rec = plain.get(at..at + stride)?;
            let (offset, _, stored, decoded, _, _) = if wide {
                decode_wide(rec, stride)?
            } else {
                decode_record(rec)?
            };
            if offset < data_start
                || offset.checked_add(stored)? > end
                || decoded >> 44 != 0
            {
                return None;
            }
            spans.push((offset, stored));
        }
        spans.sort_unstable();
        spans
            .windows(2)
            .all(|w| w[0] == w[1] || w[0].0 + w[0].1 <= w[1].0)
            .then_some(())
    };
    (start_at..)
        .step_by(8)
        .take_while(|&s| s + count * stride <= plain.len())
        .find(|&s| valid(s).is_some())
        .map(|s| (s, count, stride))
}

/// Parses 24-byte (or wide) records starting at `table_at`.
pub(crate) fn parse(plain: &[u8], table_at: usize, count: usize, stride: usize) -> Vec<Entry> {
    (0..count)
        .filter_map(|index| {
            let at = table_at + index * stride;
            let rec = plain.get(at..at + stride)?;
            let (offset, flags, stored, decoded, ty, deflate) = if stride > RECORD {
                decode_wide(rec, stride)?
            } else {
                decode_record(rec)?
            };
            let mut raw = [0u8; RECORD];
            let n = RECORD.min(rec.len());
            raw[..n].copy_from_slice(&rec[..n]);
            Some(Entry {
                index,
                offset,
                size: stored,
                decoded_size: Some(decoded),
                size_hint: 0,
                aux: 0,
                flags,
                type_byte: ty,
                deflate,
                name_hash: None,
                name_hash64: None,
                chunk_fmt: 0,
                chunks: Vec::new(),
                cipher: None,
                lead: 0,
                digest: None,
                trailer: Vec::new(),
                raw,
            })
        })
        .collect()
}

/// Finds the compact record table used by nested content archives.
pub(crate) fn detect_compact(plain: &[u8], data: &[u8], data_start: u64) -> Option<(usize, usize)> {
    let dir = plain.windows(8).position(|w| w == COL_LOC_RSC.to_le_bytes())?;
    let count = u32::from_le_bytes(plain.get(dir + 8..dir + 12)?.try_into().unwrap()) as usize;
    if count == 0 {
        return None;
    }
    let valid = |at: usize| {
        let (start, stored, _) = decode_compact(&plain[at..at + COMPACT_RECORD])?;
        if stored <= COMPACT_PREFIX {
            return None;
        }
        let end = start.checked_add(stored)?;
        if start < data_start || end > data.len() as u64 {
            return None;
        }
        let lead = &data[start as usize..(start + COMPACT_PREFIX) as usize];
        lead.iter().all(|&b| b == 0).then_some(())
    };
    (align(dir + 24, 8)..)
        .step_by(8)
        .take_while(|&s| s + count * COMPACT_RECORD <= plain.len())
        .find(|&s| (0..count).all(|i| valid(s + i * COMPACT_RECORD).is_some()))
        .map(|s| (s, count))
}

/// Parses compact records starting at `table_at`.
pub(crate) fn parse_compact(plain: &[u8], table_at: usize, count: usize) -> Vec<Entry> {
    (0..count)
        .filter_map(|index| {
            let at = table_at + index * COMPACT_RECORD;
            let rec = plain.get(at..at + COMPACT_RECORD)?;
            let (start, stored, w) = decode_compact(rec)?;
            let mut raw = [0u8; RECORD];
            raw[..COMPACT_RECORD].copy_from_slice(rec);
            Some(Entry {
                index,
                offset: start,
                size: stored,
                decoded_size: None,
                size_hint: w[0],
                aux: w[4],
                flags: w[1],
                type_byte: None,
                deflate: false,
                name_hash: None,
                name_hash64: None,
                chunk_fmt: 0,
                chunks: Vec::new(),
                cipher: None,
                lead: COMPACT_PREFIX as u8,
                digest: None,
                trailer: Vec::new(),
                raw,
            })
        })
        .collect()
}

/// Name hashes of a record table, indexed like the records.
pub(crate) fn name_hashes(plain: &[u8], table_at: usize, compact: bool) -> Vec<u32> {
    let records = if compact { COL_LOC_RSC } else { COL_LOC };
    let (Some((_, rec_off, _)), Some((count, off, 4))) =
        (column(plain, records), column(plain, COL_NAME32))
    else {
        return Vec::new();
    };
    let Some(at) = table_at.checked_add(off).and_then(|v| v.checked_sub(rec_off)) else {
        return Vec::new();
    };
    plain
        .get(at..at + count * 4)
        .map_or(Vec::new(), |b| {
            b.chunks_exact(4)
                .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
                .collect()
        })
}

pub(crate) fn attach_names(entries: &mut [Entry], hashes: &[u32]) {
    for entry in entries {
        entry.name_hash = hashes
            .get(entry.index)
            .copied()
            .filter(|&h| h != 0)
            .or(entry.name_hash);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quads(q: [u64; 3]) -> Vec<u8> {
        q.iter().flat_map(|v| v.to_le_bytes()).collect()
    }

    #[test]
    fn records_carry_offset_stored_and_decoded_sizes() {
        let plain = [
            quads([0x100, 0xc2b9, 0xc2b90]),
            quads([0xc400, 0x3642b, 0x3642b0]),
        ]
        .concat();
        let (start, count, stride) = detect(&plain, 0x260, 0x4282b0, 2).unwrap();
        let entries = parse(&plain, start, count, stride);
        assert_eq!(entries.len(), 2);
        assert_eq!(
            (entries[0].offset, entries[0].size, entries[0].decoded_size),
            (0x1000, 0xc2b90, Some(0xc2b90))
        );
        assert_eq!(
            (entries[1].offset, entries[1].size, entries[1].decoded_size),
            (0xc4000, 0x3642b0, Some(0x3642b0))
        );
    }

    #[test]
    fn compact_layout_from_directory() {
        let mut plain = vec![0u8; 0x60];
        plain[0..8].copy_from_slice(&COL_LOC_RSC.to_le_bytes());
        plain[8..12].copy_from_slice(&1u32.to_le_bytes());
        for (i, w) in [0x201bu32, 0xe601, 0xb5e, 0x100, 4].iter().enumerate() {
            plain[0x30 + i * 4..0x34 + i * 4].copy_from_slice(&w.to_le_bytes());
        }
        let mut data = vec![0u8; 0xd000];
        assert_eq!(detect_compact(&plain, &data, 0x2b0), Some((0x30, 1)));
        data[0x1008] = 1;
        assert_eq!(detect_compact(&plain, &data, 0x2b0), None);
        let entries = parse_compact(&plain, 0x30, 1);
        assert_eq!(
            (entries[0].offset, entries[0].size, entries[0].aux),
            (0x1000, 0xb5e0, 4)
        );
    }

    #[test]
    fn chunk_descriptors_decode_like_the_game() {
        assert_eq!(
            chunk_desc(0x3000_0000_fe12_fc30, 3).unwrap(),
            Chunk {
                stored: 494,
                pad: 2,
                size: 976,
                codec: 3
            }
        );
        let c = chunk_desc(0x3000_0d1d_2d93_0000, 3).unwrap();
        assert_eq!((c.stored, c.pad, c.size, c.codec), (53869, 3, 0x10000, 3));
        assert!(chunk_desc(0, 9).is_err());
    }
}
