//! Archive key discovery and TOC decryption.

use crate::crypto::{self, KeySchedule, KEY_COUNT, TAG_IV};
use crate::entry::{self, Entry};
use crate::error::{Error, Result};
use crate::header::Header;

/// Recovered TOC and entries.
#[derive(Clone)]
pub(crate) struct Tables {
    /// Full decrypted TOC (header included, offsets match the file).
    pub plain: Vec<u8>,
    /// Index into the embedded key set for the archive's first TOC stream.
    pub key_index: usize,
    /// Recovered entries.
    pub entries: Vec<Entry>,
    /// Whether the graph-header magic was found.
    pub graph: bool,
}

fn align(x: usize, a: usize) -> usize {
    if a == 0 {
        x
    } else {
        x.div_ceil(a) * a
    }
}

/// Decrypts the TOC as the game does: the first stream with the fixed key and
/// IV from the header's cipher type, then the rest and the trailer with the key
/// and IV stored in TOC chunk 1.
fn decrypt_streams(data: &[u8], header: &Header) -> Option<(Vec<u8>, usize)> {
    let toc_size = header.payload_start as usize;
    let toc_end = header.toc_end() as usize;
    let mut plain = data[..toc_size].to_vec();
    if header.crypt == 0 {
        return Some((plain, 0));
    }
    let (key_id, iv) = match header.crypt >> 1 {
        4 => (0x1000_0001u32, crypto::TOC_IV_KEY4),
        1 => (1u32, crypto::TOC_IV_KEY1),
        _ => return None,
    };
    let first = KeySchedule::index_of_id(key_id)?;
    let first_schedule = KeySchedule::from_index(first).ok()?;

    let a_end = 0x40usize.checked_add(align(header.chunk_dir_len() * 8, 16))?;
    let b_end = a_end.checked_add(header.chunk_data_len as usize)?;
    let ab_end = b_end.checked_sub(header.digest_len as usize)?;
    if a_end > toc_end || ab_end > toc_end || toc_end > toc_size {
        return None;
    }
    first_schedule.decrypt_cbc(&mut plain[0x40..ab_end], &iv);

    // Chunk 1 carries the key and IV of the rest of the TOC and the trailer.
    let chunk1 = (0..header.chunk_dir_len()).find_map(|i| {
        let o = 0x40 + i * 8;
        let id = u16::from_le_bytes(plain.get(o..o + 2)?.try_into().ok()?);
        if id != 1 {
            return None;
        }
        let off = u32::from_le_bytes(plain.get(o + 4..o + 8)?.try_into().ok()?) as usize;
        let at = a_end.checked_add(off)?;
        let key = u32::from_le_bytes(plain.get(at..at + 4)?.try_into().ok()?);
        let alg = u16::from_le_bytes(plain.get(at + 4..at + 6)?.try_into().ok()?);
        let civ: [u8; 16] = plain.get(at + 6..at + 22)?.try_into().ok()?;
        (alg == 0x10).then_some((key, civ))
    });

    if let Some((key, civ)) = chunk1 {
        let rest_key = KeySchedule::index_of_id(key)?;
        let rest = KeySchedule::from_index(rest_key).ok()?;
        if ab_end < toc_end {
            rest.decrypt_cbc(&mut plain[ab_end..toc_end], &civ);
        }
        if toc_end < toc_size {
            let mut trailer = plain[toc_end..toc_size].to_vec();
            rest.decrypt_cbc(&mut trailer, &civ);
            plain[toc_end..].copy_from_slice(&trailer);
        }
    }
    Some((plain, first))
}

impl Tables {
    /// Recovers the TOC by decrypting its streams and parsing the column store,
    /// falling back to a record scan only for non-standard TOCs.
    pub(crate) fn recover(data: &[u8], header: &Header) -> Result<Self> {
        let toc_size = header.payload_start as usize;
        if toc_size > data.len() || toc_size <= crate::HEADER_SIZE {
            return Err(Error::InvalidLayout {
                reason: "TOC size outside archive",
            });
        }
        let archive_end = (data.len() as u64).saturating_sub(u64::from(header.trailer_size));
        let declared = header.entry_count as usize;

        if let Some((plain, key_index)) = decrypt_streams(data, header) {
            let graph = entry::has_graph_magic(&plain[crate::HEADER_SIZE..]);
            if let Some(entries) = entry::parse_columns(&plain, header, data.len() as u64) {
                if !entries.is_empty() || declared == 0 {
                    return Ok(Self {
                        plain,
                        key_index,
                        entries,
                        graph,
                    });
                }
            }
            // A non-standard record table: scan the same plaintext.
            if let Some((start, count, stride)) =
                entry::detect(&plain, header.payload_start as u64, archive_end, declared)
            {
                let entries = entry::parse(&plain, start, count, stride);
                if !entries.is_empty() || declared == 0 {
                    return Ok(Self {
                        plain,
                        key_index,
                        entries,
                        graph,
                    });
                }
            }
            if let Some((start, count)) =
                entry::detect_compact(&plain, data, header.payload_start as u64)
            {
                let entries = entry::parse_compact(&plain, start, count);
                if !entries.is_empty() || declared == 0 {
                    return Ok(Self {
                        plain,
                        key_index,
                        entries,
                        graph,
                    });
                }
            }
        }

        // Legacy fallback for archives whose stream keys are not in the
        // embedded key set: try every TOC key with the old fixed IV.
        let mut best: Option<(usize, Vec<u8>, Vec<Entry>, bool)> = None;
        let mut best_key = 0;
        for index in 0..KEY_COUNT {
            let Ok(schedule) = KeySchedule::from_index(index) else {
                continue;
            };
            let mut plain = data[..toc_size].to_vec();
            if header.crypt != 0 {
                schedule.decrypt_cbc(&mut plain[crate::HEADER_SIZE..], &TAG_IV);
            }
            let graph = entry::has_graph_magic(&plain[crate::HEADER_SIZE..]);
            let mut candidates: Vec<Vec<Entry>> = Vec::new();
            if let Some(mut entries) = entry::parse_columns(&plain, header, data.len() as u64) {
                for entry in &mut entries {
                    entry.digest = None;
                    entry.trailer.clear();
                }
                candidates.push(entries);
            }
            if let Some((start, count, stride)) =
                entry::detect(&plain, header.payload_start as u64, archive_end, declared)
            {
                let mut entries = entry::parse(&plain, start, count, stride);
                entry::attach_names(&mut entries, &entry::name_hashes(&plain, start, false));
                candidates.push(entries);
            }
            if let Some((start, count)) =
                entry::detect_compact(&plain, data, header.payload_start as u64)
            {
                let mut entries = entry::parse_compact(&plain, start, count);
                entry::attach_names(&mut entries, &entry::name_hashes(&plain, start, true));
                candidates.push(entries);
            }
            let entries = candidates
                .into_iter()
                .max_by_key(Vec::len)
                .unwrap_or_default();
            let score = entries.len() * 2 + usize::from(graph);
            let replace = match &best {
                None => true,
                Some((best_score, ..)) => score > *best_score,
            };
            if replace {
                best = Some((score, plain, entries, graph));
                best_key = index;
            }
        }

        let Some((_, plain, entries, graph)) = best else {
            return Err(Error::InvalidLayout {
                reason: "no TOC records recovered with any key",
            });
        };
        if entries.is_empty() && header.entry_count != 0 {
            return Err(Error::InvalidLayout {
                reason: "TOC declares entries but none were recovered",
            });
        }
        Ok(Self {
            plain,
            key_index: best_key,
            entries,
            graph,
        })
    }
}
