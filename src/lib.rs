#![warn(missing_docs)]

//! RPF9 archive reader.
//!
//! Parses the encrypted TOC column store, both the 24-byte and 20-byte compact
//! location records, name-hash columns, chunk tables, the per-entry file
//! cipher and trailer digest/array columns. Nested archives are opened with
//! [`Rpf::nested`].
//!
//! ```
//! # fn demo(data: &[u8]) -> rpf9::Result<()> {
//! let rpf = rpf9::Rpf::parse(data)?;
//! for entry in rpf.entries() {
//!     let bytes = rpf.read(entry)?;
//!     println!("{:#x} {} bytes", entry.offset, bytes.len());
//! }
//! # Ok(()) }
//! ```
pub mod crypto;
mod entry;
mod keyring;
pub mod names;
pub mod reader;

pub mod error;
pub mod header;
#[cfg(feature = "mmap")]
pub mod mmap;

/// Archive magic, the bytes `9FPR` on disk.
pub const MAGIC: [u8; 4] = *b"9FPR";
/// Plaintext header size.
pub const HEADER_SIZE: usize = 0x40;

pub use entry::{Chunk, Cipher, Entry, TrailerValue};
pub use error::{Error, Result};
pub use header::Header;
#[cfg(feature = "mmap")]
pub use mmap::MappedFile;
pub use names::Dict;
pub use reader::Rpf;
