//! Memory-mapped archive files.

use std::fs::File;
use std::path::Path;

/// A memory-mapped archive file.
pub struct MappedFile {
    map: memmap2::Mmap,
}

impl MappedFile {
    /// Maps a file for reading.
    ///
    /// ```no_run
    /// let mapped = rpf9::MappedFile::open("archive.rpf")?;
    /// assert!(!mapped.as_slice().is_empty());
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn open(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let file = File::open(path)?;
        let map = unsafe { memmap2::Mmap::map(&file)? };
        Ok(Self { map })
    }

    /// The mapped bytes.
    ///
    /// ```no_run
    /// let mapped = rpf9::MappedFile::open("archive.rpf")?;
    /// let _bytes = mapped.as_slice();
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn as_slice(&self) -> &[u8] {
        &self.map
    }

    /// Parses this mapping as an RPF9 archive.
    ///
    /// ```no_run
    /// let mapped = rpf9::MappedFile::open("archive.rpf")?;
    /// let rpf = mapped.parse()?;
    /// println!("{} entries", rpf.entries().len());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn parse(&self) -> crate::Result<crate::Rpf<'_>> {
        crate::Rpf::parse(self.as_slice())
    }
}

impl AsRef<[u8]> for MappedFile {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}
