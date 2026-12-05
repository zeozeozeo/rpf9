//! Entry name hashes and optional name dictionaries.
//!
//! RPF9 stores two hashes of each name instead of the string: a 32-bit joaat
//! in column `0xb7076b6245d35fb5` and the low 64 bits of MurmurHash3 x64_128
//! (seed 0) in column `0x73bcb72dce74f11f`, both over the lowercase name.

use std::collections::HashMap;
use std::io::BufRead;
use std::path::Path;

/// The format's Jenkins one-at-a-time hash, as stored in the 32-bit name column.
///
/// ```
/// assert_eq!(rpf9::names::joaat("skel_root"), 0x6686_685c);
/// assert_eq!(rpf9::names::joaat(""), 0);
/// ```
pub fn joaat(name: &str) -> u32 {
    let mut h: u32 = 0;
    for b in name.bytes() {
        h = h.wrapping_add(u32::from(b));
        h = h.wrapping_add(h << 10);
        h ^= h >> 6;
    }
    h = h.wrapping_add(h << 3);
    h ^= h >> 11;
    h.wrapping_add(h << 15)
}

/// Low 64 bits of MurmurHash3 x64_128 with seed 0.
///
/// ```
/// assert_eq!(
///     rpf9::names::murmur3_64("common"),
///     rpf9::names::murmur3_64("common")
/// );
/// assert_ne!(rpf9::names::murmur3_64("common"), 0);
/// ```
pub fn murmur3_64(name: &str) -> u64 {
    const C1: u64 = 0x87c3_7b91_1142_53d5;
    const C2: u64 = 0x4cf5_ad43_2745_937f;
    let data = name.as_bytes();
    let mut h1: u64 = 0;
    let mut h2: u64 = 0;
    let mut chunks = data.chunks_exact(16);
    for block in &mut chunks {
        let k1 = u64::from_le_bytes(block[0..8].try_into().unwrap());
        let k2 = u64::from_le_bytes(block[8..16].try_into().unwrap());
        let mut k1 = k1.wrapping_mul(C1);
        k1 = k1.rotate_left(31).wrapping_mul(C2);
        h1 ^= k1;
        h1 = h1.rotate_left(27).wrapping_add(h2).wrapping_mul(5).wrapping_add(0x52dc_e729);
        let mut k2 = k2.wrapping_mul(C2);
        k2 = k2.rotate_left(33).wrapping_mul(C1);
        h2 ^= k2;
        h2 = h2.rotate_left(31).wrapping_add(h1).wrapping_mul(5).wrapping_add(0x3849_5ab5);
    }
    let tail = chunks.remainder();
    let mut k1: u64 = 0;
    let mut k2: u64 = 0;
    for (i, &b) in tail.iter().enumerate() {
        if i < 8 {
            k1 |= u64::from(b) << (8 * i);
        } else {
            k2 |= u64::from(b) << (8 * (i - 8));
        }
    }
    if !tail.is_empty() {
        k1 = k1.wrapping_mul(C1);
        k1 = k1.rotate_left(31).wrapping_mul(C2);
        h1 ^= k1;
        if tail.len() > 8 {
            k2 = k2.wrapping_mul(C2);
            k2 = k2.rotate_left(33).wrapping_mul(C1);
            h2 ^= k2;
        }
    }
    let len = data.len() as u64;
    h1 ^= len;
    h2 ^= len;
    h1 = h1.wrapping_add(h2);
    h2 = h2.wrapping_add(h1);
    h1 = fmix64(h1);
    h2 = fmix64(h2);
    h1.wrapping_add(h2)
}

fn fmix64(mut k: u64) -> u64 {
    k ^= k >> 33;
    k = k.wrapping_mul(0xff51_afd7_ed55_8ccd);
    k ^= k >> 33;
    k = k.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    k ^ (k >> 33)
}

/// `(joaat, murmur3_64)` of a name after lowercasing it, as names are stored.
///
/// ```
/// let (joaat, _) = rpf9::names::name_hashes("CMapData");
/// assert_eq!(joaat, rpf9::names::joaat("cmapdata"));
/// ```
pub fn name_hashes(name: &str) -> (u32, u64) {
    let lower = name.to_ascii_lowercase();
    (joaat(&lower), murmur3_64(&lower))
}

/// Extension of a type byte from the executable's type table.
///
/// ```
/// assert_eq!(rpf9::names::type_ext(0), "rpf");
/// assert_eq!(rpf9::names::type_ext(5), "ztd");
/// assert_eq!(rpf9::names::type_ext(0xff), "bin");
/// ```
pub fn type_ext(ty: u8) -> &'static str {
    const EXT: [&str; 19] = [
        "rpf", "zmf", "zdr", "zft", "zdd", "ztd", "zbn", "zbd", "zpd", "zbs", "zsd", "zmt",
        "zsc", "zcs", "zdatb", "zbdr", "zbdd", "zbft", "zvert",
    ];
    EXT.get(usize::from(ty)).copied().unwrap_or("bin")
}

/// Hash -> name dictionaries, loaded from `hash name` or `name` lines.
#[derive(Clone, Debug, Default)]
pub struct Dict {
    by32: HashMap<u32, String>,
    by64: HashMap<u64, String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TsvMode {
    /// `hash<TAB>names<TAB>sources[<TAB>in_mit_index]`
    Community,
    /// `hash<TAB>kind<TAB>name<TAB>other_names`
    Game,
}

fn parse_hash32(text: &str) -> Option<u32> {
    let hex = text.trim().trim_start_matches("0x").trim_start_matches("0X");
    (hex.len() == 8 && hex.chars().all(|c| c.is_ascii_hexdigit()))
        .then(|| u32::from_str_radix(hex, 16).ok())
        .flatten()
}

fn first_pipe(text: &str) -> Option<&str> {
    text.split('|').map(str::trim).find(|name| !name.is_empty())
}

fn tsv_mode(line: &str) -> Option<TsvMode> {
    let mut fields = line.split('\t');
    if fields.next()? != "hash" {
        return None;
    }
    match fields.next()? {
        "names" => Some(TsvMode::Community),
        "kind" => Some(TsvMode::Game),
        _ => None,
    }
}

fn first_line(path: &Path) -> crate::Result<String> {
    let file = std::fs::File::open(path)?;
    let mut line = String::new();
    std::io::BufReader::new(file).read_line(&mut line)?;
    Ok(line)
}

impl Dict {
    /// Loads a dictionary from `hash name`/bare-name text or a hash-database
    /// TSV. A directory is searched recursively for recognized database files.
    ///
    /// ```no_run
    /// let dict = rpf9::Dict::load("names.txt")?;
    /// assert!(dict.name32(0).is_none());
    /// # Ok::<(), rpf9::Error>(())
    /// ```
    pub fn load(path: impl AsRef<Path>) -> crate::Result<Self> {
        let path = path.as_ref();
        if path.is_dir() {
            return Self::load_hash_database(path);
        }
        let text = std::fs::read_to_string(path)?;
        Ok(Self::parse(&text))
    }

    /// Loads every recognized hash-database TSV under `root`.
    ///
    /// Recognized layouts are `hash<TAB>names<TAB>sources` (the community and
    /// community-gpl tables) and `hash<TAB>kind<TAB>name<TAB>other_names`
    /// (the game data table). Other TSVs are ignored. Database rows fill the
    /// 32-bit joaat lookup only; use [`Self::name64`] with a hand-built
    /// dictionary when a 64-bit MurmurHash3 lookup is needed.
    ///
    /// ```no_run
    /// let dict = rpf9::Dict::load_hash_database("hash-database")?;
    /// assert!(dict.name32(0x0000_06ec).is_some());
    /// # Ok::<(), rpf9::Error>(())
    /// ```
    pub fn load_hash_database(root: impl AsRef<Path>) -> crate::Result<Self> {
        let mut dict = Self::default();
        let mut files = Vec::new();
        let mut stack = vec![root.as_ref().to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("tsv"))
                {
                    files.push(path);
                }
            }
        }
        files.sort();
        for file in files {
            let Ok(line) = first_line(&file) else {
                continue;
            };
            if tsv_mode(line.trim_end()).is_none() {
                continue;
            }
            let text = std::fs::read_to_string(&file)?;
            dict.merge(Self::parse_tsv(&text));
        }
        Ok(dict)
    }

    /// Parses dictionary text of `hash name`/bare-name lines or a recognized
    /// hash-database TSV.
    ///
    /// ```
    /// let dict = rpf9::Dict::parse("0x6686685c skel_root\ncommon\n");
    /// assert_eq!(dict.name32(0x6686_685c), Some("skel_root"));
    /// assert_eq!(dict.name32(rpf9::names::joaat("common")), Some("common"));
    /// ```
    pub fn parse(text: &str) -> Self {
        if let Some(line) = text.lines().find(|line| !line.trim().is_empty()) {
            if tsv_mode(line.trim_end()).is_some() {
                return Self::parse_tsv(text);
            }
        }
        let mut dict = Self::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            let Some(first) = parts.next() else {
                continue;
            };
            let hex = first.trim_start_matches("0x").trim_start_matches("0X");
            let is_hash = hex.len() == 8 && hex.chars().all(|c| c.is_ascii_hexdigit());
            let name = parts.next();
            if is_hash {
                if let Some(name) = name {
                    let hash = u32::from_str_radix(hex, 16).unwrap();
                    let lower = name.to_ascii_lowercase();
                    dict.by32.entry(hash).or_insert_with(|| lower.clone());
                    dict.by64.entry(murmur3_64(&lower)).or_insert(lower);
                }
            } else {
                let lower = first.to_ascii_lowercase();
                dict.by32.insert(joaat(&lower), lower.clone());
                dict.by64.insert(murmur3_64(&lower), lower);
            }
        }
        dict
    }

    /// Parses a hash-database TSV with a recognized header.
    ///
    /// ```
    /// let text = "hash\tnames\tsources\n000006ec\tprop_am_gate | prop_am_gate_lower\tviceviewervi\n";
    /// let dict = rpf9::Dict::parse_tsv(text);
    /// assert_eq!(dict.name32(0x0000_06ec), Some("prop_am_gate"));
    /// ```
    pub fn parse_tsv(text: &str) -> Self {
        let mut dict = Self::default();
        let mut mode = None;
        for line in text.lines() {
            let line = line.trim_end();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            if fields.first().is_some_and(|field| *field == "hash") {
                mode = tsv_mode(line);
                continue;
            }
            let Some(mode) = mode else {
                continue;
            };
            let Some(hash) = fields.first().and_then(|field| parse_hash32(field)) else {
                continue;
            };
            let name = match mode {
                TsvMode::Game => fields
                    .get(2)
                    .map(|name| name.trim())
                    .filter(|name| !name.is_empty())
                    .or_else(|| fields.get(3).and_then(|names| first_pipe(names))),
                TsvMode::Community => fields.get(1).and_then(|names| first_pipe(names)),
            };
            if let Some(name) = name {
                dict.by32.entry(hash).or_insert_with(|| name.to_string());
            }
        }
        dict
    }

    fn merge(&mut self, other: Self) {
        for (hash, name) in other.by32 {
            self.by32.entry(hash).or_insert(name);
        }
        for (hash, name) in other.by64 {
            self.by64.entry(hash).or_insert(name);
        }
    }

    /// Name stored for a 32-bit joaat, if any.
    ///
    /// ```
    /// let dict = rpf9::Dict::parse("skel_root\n");
    /// assert_eq!(dict.name32(0x6686_685c), Some("skel_root"));
    /// assert_eq!(dict.name32(1), None);
    /// ```
    pub fn name32(&self, hash: u32) -> Option<&str> {
        self.by32.get(&hash).map(String::as_str)
    }

    /// Name stored for a 64-bit MurmurHash3 value, if any.
    ///
    /// ```
    /// let hash = rpf9::names::murmur3_64("common");
    /// let dict = rpf9::Dict::parse("common\n");
    /// assert_eq!(dict.name64(hash), Some("common"));
    /// ```
    pub fn name64(&self, hash: u64) -> Option<&str> {
        self.by64.get(&hash).map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joaat_matches_known_names() {
        assert_eq!(joaat(""), 0);
        assert_eq!(joaat("skel_root"), 0x6686685c);
        assert_eq!(joaat("CMapData"), 0xd3593fa6);
        assert_eq!(name_hashes("CMapData").0, joaat("cmapdata"));
    }

    #[test]
    fn dict_parses_hash_and_bare_lines() {
        let dict = Dict::parse("0x6686685c skel_root\ncommon\ndeadbeef note\n");
        assert_eq!(dict.name32(0x6686685c), Some("skel_root"));
        assert_eq!(dict.name32(joaat("common")), Some("common"));
        assert_eq!(dict.name64(murmur3_64("common")), Some("common"));
    }

    #[test]
    fn dict_parses_community_and_game_tsv() {
        let community = "hash\tnames\tsources\n000006ec\tprop_am_gate | prop_am_gate_lower\tviceviewervi\n";
        let dict = Dict::parse(community);
        assert_eq!(dict.name32(0x0000_06ec), Some("prop_am_gate"));

        let game = "hash\tkind\tname\tother_names\n00abb0c0\tvehicle\tcarbonrs\t\n0007f78b\tped\t\ts_m_x_mc_firefighteruniform_00\n";
        let dict = Dict::parse(game);
        assert_eq!(dict.name32(0x00ab_b0c0), Some("carbonrs"));
        assert_eq!(
            dict.name32(0x0007_f78b),
            Some("s_m_x_mc_firefighteruniform_00")
        );
    }

    #[test]
    fn dict_loads_database_directory() {
        let root = std::env::temp_dir().join(format!("rpf9-hash-db-{}", std::process::id()));
        let community = root.join("data/community");
        let game = root.join("data/game");
        let save = root.join("data/save");
        std::fs::create_dir_all(&community).unwrap();
        std::fs::create_dir_all(&game).unwrap();
        std::fs::create_dir_all(&save).unwrap();
        std::fs::write(
            community.join("hashes_0.tsv"),
            "hash\tnames\tsources\n000006ec\tprop_am_gate\tviceviewervi\n",
        )
        .unwrap();
        std::fs::write(
            game.join("game_data.tsv"),
            "hash\tkind\tname\tother_names\n00abb0c0\tvehicle\tcarbonrs\t\n",
        )
        .unwrap();
        std::fs::write(save.join("items.tsv"), "hash\tother\n000006ec\tignored\n").unwrap();

        let dict = Dict::load(&root).unwrap();
        assert_eq!(dict.name32(0x0000_06ec), Some("prop_am_gate"));
        assert_eq!(dict.name32(0x00ab_b0c0), Some("carbonrs"));
        let _ = std::fs::remove_dir_all(root);
    }
}
