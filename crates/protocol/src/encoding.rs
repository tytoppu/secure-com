//! Byte-level encoding helpers — spec §2 (`enc()`) and §5 (integers).
//!
//! Public keys are encoded as `type(1) || raw`, with pairwise disjoint types, so a DH key can
//! never be read where a KEM key is expected (PQXDH key-confusion attack, spec §2).

use crate::error::Error;

pub const X25519_LEN: usize = 32;
pub const ED25519_LEN: usize = 32;
pub const MLKEM768_EK_LEN: usize = 1184;
pub const MLKEM768_CT_LEN: usize = 1088;
pub const MLDSA65_PK_LEN: usize = 1952;

/// Type byte of an encoded public key (spec §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyType {
    X25519 = 0x01,
    MlKem768 = 0x02,
    Ed25519 = 0x03,
    MlDsa65 = 0x04,
}

/// Appends `type || raw` to `out`. The raw length is fixed by the array type `N`.
pub fn put_key<const N: usize>(out: &mut Vec<u8>, key_type: KeyType, raw: &[u8; N]) {
    out.push(key_type as u8);
    out.extend_from_slice(raw);
}

pub fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

/// Bounds-checked reader over untrusted input. Never panics.
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(input: &'a [u8]) -> Self {
        Self { rest: input }
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let (head, tail) = self.rest.split_first_chunk::<N>().ok_or(Error::Truncated)?;
        self.rest = tail;
        Ok(*head)
    }

    pub fn u8(&mut self) -> Result<u8, Error> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    pub fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// Reads `type || raw` and checks the type byte. Length is fixed by `N`.
    pub fn key<const N: usize>(&mut self, expected: KeyType) -> Result<[u8; N], Error> {
        if self.u8()? != expected as u8 {
            return Err(Error::WrongKeyType);
        }
        self.array()
    }

    /// Returns everything not read yet.
    pub fn rest(self) -> &'a [u8] {
        self.rest
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn key_round_trip() {
        let mut out = Vec::new();
        put_key(&mut out, KeyType::Ed25519, &[7u8; ED25519_LEN]);
        assert_eq!(out.len(), 1 + ED25519_LEN);
        assert_eq!(out.first(), Some(&0x03));
        let mut r = Reader::new(&out);
        assert_eq!(r.key::<ED25519_LEN>(KeyType::Ed25519).unwrap(), [7u8; 32]);
        assert!(r.rest().is_empty());
    }

    #[test]
    fn key_types_are_pairwise_disjoint() {
        let all = [
            KeyType::X25519,
            KeyType::MlKem768,
            KeyType::Ed25519,
            KeyType::MlDsa65,
        ];
        for a in all {
            for b in all {
                assert_eq!(a == b, a as u8 == b as u8);
            }
        }
    }

    #[test]
    fn key_with_wrong_type_is_rejected() {
        let mut out = Vec::new();
        put_key(&mut out, KeyType::X25519, &[1u8; X25519_LEN]);
        // Same length as Ed25519: only the type byte tells them apart.
        let mut r = Reader::new(&out);
        assert_eq!(
            r.key::<ED25519_LEN>(KeyType::Ed25519),
            Err(Error::WrongKeyType)
        );
    }

    #[test]
    fn truncated_inputs_are_rejected() {
        assert_eq!(Reader::new(&[]).u8(), Err(Error::Truncated));
        assert_eq!(Reader::new(&[0, 0, 0]).u32(), Err(Error::Truncated));
        assert_eq!(
            Reader::new(&[0x01; 32]).key::<X25519_LEN>(KeyType::X25519),
            Err(Error::Truncated)
        );
    }

    #[test]
    fn u32_is_big_endian() {
        let mut out = Vec::new();
        put_u32(&mut out, 0x0102_0304);
        assert_eq!(out, [1, 2, 3, 4]);
        assert_eq!(Reader::new(&out).u32().unwrap(), 0x0102_0304);
    }
}
