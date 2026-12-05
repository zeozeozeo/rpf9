//! Error type used by the reader.
//!
//! ```
//! let err = rpf9::Error::Unsupported { reason: "demo" };
//! assert!(err.to_string().contains("demo"));
//! ```

/// Errors returned while parsing an archive.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An I/O operation failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// The 64-byte header is invalid.
    #[error("invalid RPF9 header at {at:#x}: {reason}")]
    InvalidHeader {
        /// Offset of the header.
        at: usize,
        /// Why parsing failed.
        reason: &'static str,
    },
    /// The TOC or an entry range is inconsistent.
    #[error("invalid archive layout: {reason}")]
    InvalidLayout {
        /// Why the layout is invalid.
        reason: &'static str,
    },
    /// A zlib stream could not be inflated.
    #[error("zlib stream at {at:#x}: {message}")]
    Zlib {
        /// Offset of the stream.
        at: usize,
        /// Decoder message.
        message: String,
    },
    /// A key slot has no embedded key.
    #[error("no embedded table key matches key slot {index}")]
    UnknownKey {
        /// Requested key slot.
        index: usize,
    },
    /// The archive uses a feature this reader does not decode.
    #[error("unsupported RPF9 feature: {reason}")]
    Unsupported {
        /// Why the feature is unsupported.
        reason: &'static str,
    },
}

/// Result type used by this crate.
///
/// ```
/// fn parse(data: &[u8]) -> rpf9::Result<rpf9::Rpf<'_>> {
///     rpf9::Rpf::parse(data)
/// }
/// # let _ = parse;
/// ```
pub type Result<T, E = Error> = std::result::Result<T, E>;
