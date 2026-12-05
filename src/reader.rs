//! High-level RPF9 reader.

use std::collections::BTreeMap;
use std::io::Read;
use std::io::Write;
use std::ops::Range;
use std::path::Path;

use crate::crypto::{EncryptSchedule, ENC_KEY_COUNT};
use crate::entry::{self, Entry};
use crate::error::{Error, Result};
use crate::header::Header;
use crate::keyring::Tables;
use crate::names::{self, Dict};

/// A parsed RPF9 archive with its recovered column store.
#[derive(Clone)]
pub struct Rpf<'a> {
    data: &'a [u8],
    header: Header,
    tables: Tables,
}

impl std::fmt::Debug for Rpf<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rpf")
            .field("header", &self.header)
            .field("entries", &self.entries().len())
            .field("key", &self.tables.key_index)
            .finish()
    }
}

impl<'a> Rpf<'a> {
    /// Parses an archive from memory.
    ///
    /// ```no_run
    /// # fn demo(data: &[u8]) -> rpf9::Result<()> {
    /// let rpf = rpf9::Rpf::parse(data)?;
    /// println!("{} entries", rpf.entries().len());
    /// # Ok(()) }
    /// ```
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let header = Header::parse(data, 0)?;
        let tables = Tables::recover(data, &header)?;
        Ok(Self {
            data,
            header,
            tables,
        })
    }

    /// The archive bytes this reader borrows.
    ///
    /// ```no_run
    /// # fn demo(data: &[u8]) -> rpf9::Result<()> {
    /// let rpf = rpf9::Rpf::parse(data)?;
    /// assert_eq!(rpf.data().as_ptr(), data.as_ptr());
    /// # Ok(()) }
    /// ```
    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    /// The parsed plaintext header.
    ///
    /// ```no_run
    /// # fn demo(data: &[u8]) -> rpf9::Result<()> {
    /// let rpf = rpf9::Rpf::parse(data)?;
    /// println!("{} columns", rpf.header().columns);
    /// # Ok(()) }
    /// ```
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The decrypted TOC. Offsets match the file.
    ///
    /// ```no_run
    /// # fn demo(data: &[u8]) -> rpf9::Result<()> {
    /// let rpf = rpf9::Rpf::parse(data)?;
    /// assert_eq!(rpf.toc().len(), rpf.header().payload_start as usize);
    /// # Ok(()) }
    /// ```
    pub fn toc(&self) -> &[u8] {
        &self.tables.plain
    }

    /// Recovered payload entries.
    ///
    /// Directory records are not payloads: `header().entry_count` counts them,
    /// while this list contains payload rows only, so its length can be less.
    ///
    /// ```no_run
    /// # fn demo(data: &[u8]) -> rpf9::Result<()> {
    /// let rpf = rpf9::Rpf::parse(data)?;
    /// for entry in rpf.entries() {
    ///     println!("#{} {:#x}", entry.index, entry.offset);
    /// }
    /// # Ok(()) }
    /// ```
    pub fn entries(&self) -> &[Entry] {
        &self.tables.entries
    }

    /// Index of the embedded key for the archive's first TOC stream.
    ///
    /// ```no_run
    /// # fn demo(data: &[u8]) -> rpf9::Result<()> {
    /// let rpf = rpf9::Rpf::parse(data)?;
    /// let _ = rpf.key_index();
    /// # Ok(()) }
    /// ```
    pub fn key_index(&self) -> usize {
        self.tables.key_index
    }

    /// Whether the graph-header magic was recovered.
    ///
    /// ```no_run
    /// # fn demo(data: &[u8]) -> rpf9::Result<()> {
    /// let rpf = rpf9::Rpf::parse(data)?;
    /// let _ = rpf.has_graph();
    /// # Ok(()) }
    /// ```
    pub fn has_graph(&self) -> bool {
        self.tables.graph
    }

    /// Absolute range of an entry's stored bytes, lead included.
    ///
    /// ```no_run
    /// # fn demo(data: &[u8]) -> rpf9::Result<()> {
    /// let rpf = rpf9::Rpf::parse(data)?;
    /// if let Some(entry) = rpf.entries().first() {
    ///     let _ = rpf.range(entry);
    /// }
    /// # Ok(()) }
    /// ```
    pub fn range(&self, entry: &Entry) -> Range<usize> {
        let start = entry.offset as usize;
        start..(start + entry.size as usize).min(self.data.len())
    }

    /// Reads the first `n` decoded bytes of an entry.
    ///
    /// ```no_run
    /// # fn demo(data: &[u8]) -> rpf9::Result<()> {
    /// let rpf = rpf9::Rpf::parse(data)?;
    /// if let Some(entry) = rpf.entries().first() {
    ///     let head = rpf.head(entry, 16);
    ///     assert!(head.len() <= 16);
    /// }
    /// # Ok(()) }
    /// ```
    pub fn head(&self, entry: &Entry, n: usize) -> Vec<u8> {
        let mut out = self.read(entry).unwrap_or_default();
        out.truncate(n);
        out
    }

    /// Reads an entry, concatenating separately inflated zlib parts or chunks.
    ///
    /// Stored payloads are returned raw (unpadded to the declared length).
    /// Per-entry file ciphers are decrypted with the descriptor's key id, then
    /// the remaining embedded forward keys.
    ///
    /// ```no_run
    /// # fn demo(data: &[u8]) -> rpf9::Result<()> {
    /// let rpf = rpf9::Rpf::parse(data)?;
    /// for entry in rpf.entries() {
    ///     let _bytes = rpf.read(entry)?;
    /// }
    /// # Ok(()) }
    /// ```
    pub fn read(&self, entry: &Entry) -> Result<Vec<u8>> {
        Ok(self.read_blocks(entry)?.concat())
    }

    /// Reads an entry as its separate zlib/chunk blocks.
    ///
    /// ```no_run
    /// # fn demo(data: &[u8]) -> rpf9::Result<()> {
    /// let rpf = rpf9::Rpf::parse(data)?;
    /// if let Some(entry) = rpf.entries().first() {
    ///     let blocks = rpf.read_blocks(entry)?;
    ///     assert!(!blocks.is_empty());
    /// }
    /// # Ok(()) }
    /// ```
    pub fn read_blocks(&self, entry: &Entry) -> Result<Vec<Vec<u8>>> {
        let start = entry.offset as usize;
        let end = start.checked_add(entry.size as usize).ok_or(Error::InvalidLayout {
            reason: "entry range overflows",
        })?;
        if start > self.data.len() || end > self.data.len() {
            return Err(Error::InvalidLayout {
                reason: "entry range outside archive",
            });
        }
        let stored = &self.data[start..end];
        let decrypted;
        let raw = if entry.cipher.is_some() {
            decrypted = self.decrypt_entry(entry, stored)?;
            &decrypted
        } else {
            stored
        };

        if !entry.chunks.is_empty() {
            return Ok(vec![decode_chunks(entry, raw)?]);
        }

        let content = raw.get(entry.lead as usize..).unwrap_or_default();
        if entry::zlib_head(content) {
            let blocks = inflate_zlib_chain(content)?;
            let total: u64 = blocks.iter().map(|b| b.len() as u64).sum();
            if let Some(declared) = entry.decoded_size {
                if total < declared {
                    return Err(Error::Zlib {
                        at: 0,
                        message: format!(
                            "chain inflates to {total} bytes in {} parts, record declares {declared}",
                            blocks.len()
                        ),
                    });
                }
            }
            return Ok(blocks);
        }
        if entry.deflate {
            let mut out = Vec::new();
            inflate_deflate_into(content, &mut out)?;
            if let Some(declared) = entry.decoded_size {
                if out.len() as u64 != declared {
                    return Err(Error::InvalidLayout {
                        reason: "deflate entry inflated to another size",
                    });
                }
            }
            return Ok(vec![out]);
        }
        let len = entry
            .decoded_size
            .filter(|d| d.next_multiple_of(16) == entry.size)
            .unwrap_or(entry.size) as usize;
        Ok(vec![content[..len.min(content.len())].to_vec()])
    }

    /// Decrypts an entry's file-data cipher, trying the archive key first and
    /// validating candidate keys against the first zlib chunk when possible.
    fn decrypt_entry(&self, entry: &Entry, stored: &[u8]) -> Result<Vec<u8>> {
        let cipher = entry.cipher.expect("called only for encrypted entries");
        let chunked: usize = entry
            .chunks
            .iter()
            .map(|c| (c.stored + c.pad) as usize)
            .sum();
        let pos = if entry.chunks.is_empty() {
            0
        } else {
            stored.len().checked_sub(chunked).ok_or(Error::InvalidLayout {
                reason: "chunk table is larger than the stored entry",
            })?
        };
        let preferred = EncryptSchedule::index_of_id(cipher.key);
        let mut order = Vec::with_capacity(ENC_KEY_COUNT);
        if let Some(index) = preferred {
            order.push(index);
        }
        order.extend((0..ENC_KEY_COUNT).filter(|&i| Some(i) != preferred));
        let mut fallback = None;
        for index in order {
            let Ok(schedule) = EncryptSchedule::from_index(index) else {
                continue;
            };
            let mut trial = stored.to_vec();
            schedule.ctr_stripes(&mut trial[pos..], &cipher.iv, cipher.stripes);
            let verified = if !entry.chunks.is_empty() {
                decode_chunks(entry, &trial).is_ok()
            } else {
                let content = &trial[entry.lead as usize..];
                if entry::zlib_head(content) {
                    inflate_zlib_chain(content).is_ok()
                } else if entry.deflate {
                    let mut out = Vec::new();
                    inflate_deflate_into(content, &mut out).is_ok()
                } else {
                    false
                }
            };
            if verified {
                return Ok(trial);
            }
            if fallback.is_none() {
                fallback = Some(trial);
            }
        }
        fallback.ok_or(Error::Unsupported {
            reason: "no embedded key decrypts the entry's file cipher",
        })
    }

    /// Whether an entry is a nested RPF9 archive (raw, starts with `9FPR`).
    ///
    /// ```no_run
    /// # fn demo(data: &[u8]) -> rpf9::Result<()> {
    /// let rpf = rpf9::Rpf::parse(data)?;
    /// for entry in rpf.entries() {
    ///     if rpf.is_archive(entry) {
    ///         let _child = rpf.nested(entry)?;
    ///     }
    /// }
    /// # Ok(()) }
    /// ```
    pub fn is_archive(&self, entry: &Entry) -> bool {
        entry.chunks.is_empty()
            && entry.cipher.is_none()
            && entry.size >= 0x40
            && self
                .data
                .get(entry.offset as usize..entry.offset as usize + 4)
                == Some(b"9FPR")
    }

    /// Opens a nested RPF9 archive stored raw in `entry`.
    ///
    /// ```no_run
    /// # fn demo(data: &[u8]) -> rpf9::Result<()> {
    /// let rpf = rpf9::Rpf::parse(data)?;
    /// if let Some(entry) = rpf.entries().iter().find(|e| rpf.is_archive(e)) {
    ///     let child = rpf.nested(entry)?;
    ///     let _ = child.entries().len();
    /// }
    /// # Ok(()) }
    /// ```
    pub fn nested(&self, entry: &Entry) -> Result<Rpf<'_>> {
        if !self.is_archive(entry) {
            return Err(Error::InvalidLayout {
                reason: "entry is not a raw nested archive",
            });
        }
        let start = entry.offset as usize;
        Rpf::parse(&self.data[start..start + entry.size as usize])
    }

    /// A file name for an entry: dictionary name, else its name hash, plus the
    /// type extension (or a sniffed one for untyped entries).
    ///
    /// ```no_run
    /// # fn demo(data: &[u8]) -> rpf9::Result<()> {
    /// let rpf = rpf9::Rpf::parse(data)?;
    /// let dict = rpf9::Dict::parse("common\n");
    /// if let Some(entry) = rpf.entries().first() {
    ///     let _name = rpf.entry_name(entry, Some(&dict));
    ///     let _fallback = rpf.entry_name(entry, None);
    /// }
    /// # Ok(()) }
    /// ```
    pub fn entry_name(&self, entry: &Entry, dict: Option<&Dict>) -> String {
        let ext = match entry.type_byte {
            Some(ty) => names::type_ext(ty),
            None => sniff_ext(&self.head(entry, 16)),
        };
        let base = dict
            .and_then(|d| {
                entry
                    .name_hash
                    .and_then(|h| d.name32(h))
                    .or_else(|| entry.name_hash64.and_then(|h| d.name64(h)))
            })
            .map(str::to_string)
            .or_else(|| entry.name_hash64.map(|h| format!("{h:016x}")))
            .or_else(|| entry.name_hash.map(|h| format!("{h:08x}")))
            .unwrap_or_else(|| format!("{:08x}", entry.offset));
        if ext.is_empty() || ext == "bin" {
            base
        } else {
            format!("{base}.{ext}")
        }
    }

    /// Writes all entries to `dir`, one file per entry. Names are not stored by
    /// the format, so outputs use the recovered hash and type when available.
    ///
    /// ```no_run
    /// # fn demo(data: &[u8]) -> rpf9::Result<()> {
    /// let rpf = rpf9::Rpf::parse(data)?;
    /// let written = rpf.extract_all("out")?;
    /// assert_eq!(written, rpf.entries().len());
    /// # Ok(()) }
    /// ```
    pub fn extract_all(&self, dir: impl AsRef<Path>) -> Result<usize> {
        self.extract_all_with(dir, None)
    }

    /// Writes all entries to `dir`, using `dict` for names when supplied.
    ///
    /// ```no_run
    /// # fn demo(data: &[u8]) -> rpf9::Result<()> {
    /// let rpf = rpf9::Rpf::parse(data)?;
    /// let dict = rpf9::Dict::parse("common\n");
    /// let _ = rpf.extract_all_with("out", Some(&dict))?;
    /// # Ok(()) }
    /// ```
    pub fn extract_all_with(&self, dir: impl AsRef<Path>, dict: Option<&Dict>) -> Result<usize> {
        let dir = dir.as_ref();
        std::fs::create_dir_all(dir)?;
        let mut written = 0;
        for entry in &self.tables.entries {
            let bytes = match self.read(entry) {
                Ok(bytes) => bytes,
                Err(_) => self.data[self.range(entry)].to_vec(),
            };
            let name = self.entry_name(entry, dict);
            let name = if name.is_empty() {
                format!("{:08x}.bin", entry.offset)
            } else {
                name
            };
            std::fs::write(dir.join(name), &bytes)?;
            written += 1;
        }
        Ok(written)
    }

    /// Writes this archive back byte-for-byte.
    ///
    /// ```no_run
    /// # fn demo(data: &[u8]) -> rpf9::Result<()> {
    /// let rpf = rpf9::Rpf::parse(data)?;
    /// let mut out = Vec::new();
    /// rpf.write_identical(&mut out)?;
    /// assert_eq!(out, data);
    /// # Ok(()) }
    /// ```
    pub fn write_identical<W: Write>(&self, out: &mut W) -> Result<()> {
        out.write_all(self.data)?;
        Ok(())
    }

    /// Rewrites the archive, replacing stored payloads by entry index.
    ///
    /// Replacements must have exactly the same stored length as the entry they
    /// replace: the TOC ciphertext is preserved and offsets do not move. The
    /// replacement covers the whole stored range, including any lead bytes.
    ///
    /// ```no_run
    /// # fn demo(data: &[u8]) -> rpf9::Result<()> {
    /// let rpf = rpf9::Rpf::parse(data)?;
    /// let mut replacements = std::collections::BTreeMap::new();
    /// replacements.insert(0usize, vec![0u8; rpf.entries()[0].size as usize]);
    /// let mut out = Vec::new();
    /// rpf.replace_in_place(&replacements, &mut out)?;
    /// # Ok(()) }
    /// ```
    pub fn replace_in_place<W: Write>(
        &self,
        replacements: &BTreeMap<usize, Vec<u8>>,
        out: &mut W,
    ) -> Result<()> {
        let mut data = self.data.to_vec();
        for (&index, payload) in replacements {
            let entry = self.tables.entries.get(index).ok_or(Error::InvalidLayout {
                reason: "replacement index outside entry table",
            })?;
            if payload.len() != entry.size as usize {
                return Err(Error::InvalidLayout {
                    reason: "replacement length differs from stored size",
                });
            }
            let range = self.range(entry);
            data[range].copy_from_slice(payload);
        }
        out.write_all(&data)?;
        Ok(())
    }
}

fn decode_chunks(entry: &Entry, raw: &[u8]) -> Result<Vec<u8>> {
    let chunked: usize = entry
        .chunks
        .iter()
        .map(|c| (c.stored + c.pad) as usize)
        .sum();
    let mut pos = raw.len().checked_sub(chunked).ok_or(Error::InvalidLayout {
        reason: "chunk table is larger than the stored entry",
    })?;
    let mut out = Vec::with_capacity(entry.decoded_size.unwrap_or(entry.size) as usize);
    for chunk in &entry.chunks {
        let piece = raw.get(pos..pos + chunk.stored as usize).ok_or(Error::InvalidLayout {
            reason: "chunk past the stored entry",
        })?;
        let before = out.len();
        match chunk.codec {
            0 => out.extend_from_slice(piece),
            3 => inflate_zlib_into(piece, &mut out)?,
            _ => {
                return Err(Error::Unsupported {
                    reason: "chunk codec other than stored/zlib",
                })
            }
        }
        pos += (chunk.stored + chunk.pad) as usize;
        let decoded = (out.len() - before) as u64;
        if decoded != u64::from(chunk.size) {
            return Err(Error::InvalidLayout {
                reason: "chunk inflated to another size",
            });
        }
    }
    if let Some(declared) = entry.decoded_size {
        if out.len() as u64 != declared {
            return Err(Error::InvalidLayout {
                reason: "chunks do not add up to the declared size",
            });
        }
    }
    Ok(out)
}

fn inflate_zlib_into(bytes: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let mut decoder = flate2::read::ZlibDecoder::new(bytes);
    decoder.read_to_end(out).map_err(|e| Error::Zlib {
        at: 0,
        message: e.to_string(),
    })?;
    Ok(())
}

fn inflate_zlib_chain(data: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut blocks = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() && data[pos] == 0x78 {
        let mut decoder = flate2::read::ZlibDecoder::new(&data[pos..]);
        let mut block = Vec::new();
        decoder.read_to_end(&mut block).map_err(|e| Error::Zlib {
            at: pos,
            message: e.to_string(),
        })?;
        let consumed = decoder.total_in() as usize;
        if consumed == 0 {
            break;
        }
        blocks.push(block);
        pos += consumed;
        pos = pos.next_multiple_of(16);
    }
    Ok(blocks)
}

fn inflate_deflate_into(bytes: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let mut decoder = flate2::read::DeflateDecoder::new(bytes);
    decoder.read_to_end(out).map_err(|e| Error::Zlib {
        at: 0,
        message: e.to_string(),
    })?;
    Ok(())
}

/// Best-effort extension from a payload signature.
///
/// ```
/// assert_eq!(rpf9::reader::sniff_ext(b"9FPR...."), "rpf");
/// assert_eq!(rpf9::reader::sniff_ext(b"\x89PNG...."), "png");
/// assert_eq!(rpf9::reader::sniff_ext(b"????"), "bin");
/// ```
pub fn sniff_ext(bytes: &[u8]) -> &'static str {
    let head = |n: usize| bytes.get(..n);
    if head(4) == Some(b"9FPR") {
        "rpf"
    } else if head(4) == Some(b"PSIN") {
        "psin"
    } else if head(4) == Some(b"RBF0") {
        "rbf"
    } else if head(4) == Some(b"ADAT") {
        "awc"
    } else if head(4) == Some(b"SGD5") {
        "sgd5"
    } else if head(4) == Some(b"RDS5") {
        "rds5"
    } else if head(4) == Some(b"GFX\0") || head(4) == Some(b"CFX\0") {
        "gfx"
    } else if head(4) == Some(b"0DRP") {
        "ydr"
    } else if head(3) == Some(b"KB2") {
        "bk2"
    } else if head(4) == Some(b"TTPF") || head(4) == Some(b"ETPF") {
        "ttpf"
    } else if head(4) == Some(b"DDS ") {
        "dds"
    } else if head(4) == Some(b"\x89PNG") {
        "png"
    } else if head(4) == Some(b"RIFF") {
        "riff"
    } else if head(5) == Some(b"<?xml") || head(5) == Some(b"\xef\xbb\xbf<?") {
        "xml"
    } else {
        "bin"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::{COL_LOC, COL_NAME32};
    use crate::names::joaat;
    use std::io::Write;

    fn write_u16(d: &mut [u8], at: usize, v: u16) {
        d[at..at + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn write_u32(d: &mut [u8], at: usize, v: u32) {
        d[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn write_u64(d: &mut [u8], at: usize, v: u64) {
        d[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }

    /// A minimal clear TOC with two entries: one raw, one zlib.
    #[test]
    fn column_store_parses_and_reads_entries() {
        let raw = b"hello raw data!!";
        let text = b"hello zlib content";
        let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(text).unwrap();
        let compressed = encoder.finish().unwrap();
        let z_stored = compressed.len().next_multiple_of(16);
        let z_at = 0x100 + raw.len();
        let payload = 0x100 + raw.len() + z_stored;

        let header = Header {
            at: 0,
            payload_start: 0x100,
            split: 0x100,
            trailer_size: 0,
            id: 0,
            gen_word: 0,
            chunk_data_len: 0,
            columns: 2,
            trailer_columns: 0,
            entry_count: 2,
            class: 0,
            index_width: 1,
            section_flags: 1,
            crypt: 0,
            digest_len: 0,
            reserved: [0; 12],
        };
        let mut data = vec![0u8; payload];
        data[..0x40].copy_from_slice(&header.to_bytes());

        // Column descriptors at 0x40.
        write_u64(&mut data, 0x40, COL_LOC);
        write_u32(&mut data, 0x48, 2);
        write_u32(&mut data, 0x4c, 0);
        write_u16(&mut data, 0x50, 24);
        write_u64(&mut data, 0x58, COL_NAME32);
        write_u32(&mut data, 0x60, 2);
        write_u32(&mut data, 0x64, 48);
        write_u16(&mut data, 0x68, 4);
        // Index table at 0x70: entry 0 -> value 0, entry 1 -> value 1.
        data[0x70..0x74].copy_from_slice(&[0, 0, 1, 1]);
        // Location values at 0x78 and 0x90; names at 0xa8.
        write_u64(&mut data, 0x78, 0x10 | (0xff00 << 32) | (0xff << 40));
        write_u64(&mut data, 0x80, 1);
        write_u64(&mut data, 0x88, raw.len() as u64);
        let z_units = (z_stored / 16) as u64;
        write_u64(&mut data, 0x90, 0x11 | (0xff << 40));
        write_u64(&mut data, 0x98, z_units);
        write_u64(&mut data, 0xa0, text.len() as u64);
        write_u32(&mut data, 0xa8, joaat("rawentry"));
        write_u32(&mut data, 0xac, joaat("zlibentry"));

        data[0x100..0x100 + raw.len()].copy_from_slice(raw);
        data[z_at..z_at + compressed.len()].copy_from_slice(&compressed);

        let rpf = Rpf::parse(&data).unwrap();
        assert_eq!(rpf.entries().len(), 2);
        assert_eq!(rpf.entries()[0].offset, 0x100);
        assert_eq!(rpf.entries()[1].offset, z_at as u64);
        assert_eq!(rpf.read(&rpf.entries()[0]).unwrap(), raw);
        assert_eq!(rpf.read(&rpf.entries()[1]).unwrap(), text);

        let dict = Dict::parse("rawentry\nzlibentry\n");
        assert_eq!(rpf.entry_name(&rpf.entries()[0], Some(&dict)), "rawentry");
        assert_eq!(rpf.entry_name(&rpf.entries()[1], Some(&dict)), "zlibentry");
    }
}
