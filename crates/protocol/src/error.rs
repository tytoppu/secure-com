//! Error type of the crate.
//!
//! Variants carry no data: an error must never contain key material or plaintext.

use core::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Input ends before a fixed-size field.
    Truncated,
    /// Input is larger than the maximum allowed size.
    TooLarge,
    /// Unknown protocol version byte.
    UnknownVersion,
    /// Unknown message type byte.
    UnknownType,
    /// A public key's type byte does not match the expected key type (spec §2).
    WrongKeyType,
    /// AEAD ciphertext length violates spec §5.
    BadCiphertextLength,
    /// Decrypted plaintext has invalid ISO/IEC 7816-4 padding.
    BadPadding,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::Truncated => "input truncated",
            Error::TooLarge => "input too large",
            Error::UnknownVersion => "unknown protocol version",
            Error::UnknownType => "unknown message type",
            Error::WrongKeyType => "wrong public key type",
            Error::BadCiphertextLength => "invalid ciphertext length",
            Error::BadPadding => "invalid padding",
        })
    }
}

impl std::error::Error for Error {}
