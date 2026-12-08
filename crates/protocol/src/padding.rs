//! Plaintext padding — spec §5 (ISO/IEC 7816-4 to a multiple of 256 bytes).
//!
//! Hides the exact length of a message, not its order of magnitude. `unpad` runs only on
//! plaintext that already passed AEAD authentication, so its timing is not an oracle.

use zeroize::Zeroizing;

use crate::error::Error;
use crate::wire::{AEAD_TAG_LEN, MAX_MESSAGE_LEN, PADDING_BLOCK};

/// Size of the fixed part of a PREKEY message, the larger of the two types (spec §5).
const LARGEST_HEADER_LEN: usize = 4376;

/// Largest padded plaintext that fits in any message type within `MAX_MESSAGE_LEN`.
pub const MAX_PADDED_LEN: usize =
    (MAX_MESSAGE_LEN - LARGEST_HEADER_LEN - AEAD_TAG_LEN) / PADDING_BLOCK * PADDING_BLOCK;

// Compile-time check: a maximal padded plaintext fits in either message type.
const _: () = assert!(LARGEST_HEADER_LEN + MAX_PADDED_LEN + AEAD_TAG_LEN <= MAX_MESSAGE_LEN);

/// Largest plaintext accepted by `pad` (at least one padding byte is always added).
pub const MAX_PLAINTEXT_LEN: usize = MAX_PADDED_LEN - 1;

/// Appends `0x80` then zeros up to the next multiple of `PADDING_BLOCK`.
/// The result lives in a zeroizing buffer, allocated once so no copy is left behind.
pub fn pad(plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if plaintext.len() > MAX_PLAINTEXT_LEN {
        return Err(Error::TooLarge);
    }
    let padded_len = plaintext
        .len()
        .checked_add(1)
        .and_then(|n| n.checked_next_multiple_of(PADDING_BLOCK))
        .ok_or(Error::TooLarge)?;
    let mut out = Zeroizing::new(Vec::with_capacity(padded_len));
    out.extend_from_slice(plaintext);
    out.push(0x80);
    out.resize(padded_len, 0);
    Ok(out)
}

/// Returns the plaintext inside a padded buffer, or `BadPadding`.
pub fn unpad(padded: &[u8]) -> Result<&[u8], Error> {
    if padded.is_empty() || !padded.len().is_multiple_of(PADDING_BLOCK) {
        return Err(Error::BadPadding);
    }
    let marker = padded
        .iter()
        .rposition(|&b| b != 0)
        .ok_or(Error::BadPadding)?;
    match padded.split_at_checked(marker) {
        Some((plaintext, [0x80, ..])) => Ok(plaintext),
        _ => Err(Error::BadPadding),
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn max_sizes_fit_in_both_message_types() {
        assert_eq!(MAX_PADDED_LEN, 60928);
    }

    #[test]
    fn known_layouts() {
        let empty = pad(b"").unwrap();
        assert_eq!(empty.len(), 256);
        assert_eq!(empty[0], 0x80);
        assert!(empty[1..].iter().all(|&b| b == 0));

        let p = pad(b"abc").unwrap();
        assert_eq!(&p[..4], b"abc\x80");

        // 255 bytes still fit in one block; 256 need a second block for the marker.
        assert_eq!(pad(&[1; 255]).unwrap().len(), 256);
        assert_eq!(pad(&[1; 256]).unwrap().len(), 512);
        assert_eq!(pad(&[1; 256]).unwrap()[256], 0x80);
    }

    #[test]
    fn plaintext_ending_with_zeros_and_0x80_survives() {
        for msg in [&b"\x00\x00"[..], b"\x80", b"a\x80\x00", b"\x80\x80"] {
            assert_eq!(unpad(&pad(msg).unwrap()).unwrap(), msg);
        }
    }

    #[test]
    fn size_limits() {
        assert_eq!(
            pad(&vec![0; MAX_PLAINTEXT_LEN]).unwrap().len(),
            MAX_PADDED_LEN
        );
        assert_eq!(pad(&vec![0; MAX_PLAINTEXT_LEN + 1]), Err(Error::TooLarge));
    }

    #[test]
    fn rejects_invalid_padding() {
        assert_eq!(unpad(&[]), Err(Error::BadPadding));
        assert_eq!(unpad(&[0x80; 255]), Err(Error::BadPadding)); // not a block multiple
        assert_eq!(unpad(&[0; 256]), Err(Error::BadPadding)); // no marker
        let mut wrong_marker = [0u8; 256];
        wrong_marker[10] = 0x81;
        assert_eq!(unpad(&wrong_marker), Err(Error::BadPadding));
        let mut trailing = [0u8; 256];
        trailing[10] = 0x80;
        trailing[255] = 0x01; // non-zero after the marker
        assert_eq!(unpad(&trailing), Err(Error::BadPadding));
    }

    proptest! {
        #[test]
        fn round_trip(msg in prop::collection::vec(any::<u8>(), 0..2000)) {
            let padded = pad(&msg).unwrap();
            prop_assert_eq!(padded.len() % PADDING_BLOCK, 0);
            prop_assert!(padded.len() > msg.len());
            prop_assert!(padded.len() - msg.len() <= PADDING_BLOCK);
            prop_assert_eq!(unpad(&padded).unwrap(), &msg[..]);
        }

        #[test]
        fn unpad_never_panics(b in prop::collection::vec(any::<u8>(), 0..1100)) {
            let _ = unpad(&b);
        }
    }
}
