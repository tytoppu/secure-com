//! Implementation of the secure-com protocol, specified in `docs/protocol.md` (v0.3).
//!
//! Pure computation: no I/O, no logging. Each module cites the spec section it implements.
#![forbid(unsafe_code)]

pub mod encoding;
pub mod error;
pub mod kdf;
pub mod keys;
pub mod padding;
pub mod primitives;
pub mod wire;

pub use error::Error;
