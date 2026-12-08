//! Message wire format — spec §5.
//!
//! Every field has a fixed size except the trailing AEAD ciphertext, so the parser never reads
//! a length chosen by the sender. Parsing touches no secret state. The encoding is canonical:
//! `parse(b) == Ok(m)` implies `m.encode() == b` (checked by property tests and fuzzing).

use crate::encoding::{
    ED25519_LEN, KeyType, MLDSA65_PK_LEN, MLKEM768_CT_LEN, MLKEM768_EK_LEN, Reader, X25519_LEN,
    put_key, put_u32,
};
use crate::error::Error;

pub const VERSION: u8 = 0x01;
pub const TYPE_PREKEY: u8 = 0x01;
pub const TYPE_NORMAL: u8 = 0x02;

/// Maximum size of a whole message (spec §5).
pub const MAX_MESSAGE_LEN: usize = 64 * 1024;
/// AEAD tag size of XChaCha20-Poly1305.
pub const AEAD_TAG_LEN: usize = 16;
/// Plaintext is padded to a multiple of this size before encryption (spec §5).
pub const PADDING_BLOCK: usize = 256;
/// Smallest valid AEAD ciphertext: one padding block plus the tag.
pub const MIN_AEAD_LEN: usize = PADDING_BLOCK + AEAD_TAG_LEN;

/// Ratchet header fields common to both message types (spec §4, §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RatchetHeader {
    pub dh: [u8; X25519_LEN],
    pub ek: [u8; MLKEM768_EK_LEN],
    pub pn: u32,
    pub n: u32,
}

/// Handshake fields of a PREKEY message (spec §3, §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrekeyHeader {
    pub ik_ed25519: [u8; ED25519_LEN],
    pub ik_mldsa65: [u8; MLDSA65_PK_LEN],
    pub ik_dh: [u8; X25519_LEN],
    pub spk_id: u32,
    pub pqspk_id: u32,
    pub ek_a: [u8; X25519_LEN],
    pub ct_pq: [u8; MLKEM768_CT_LEN],
}

/// AEAD ciphertext whose length satisfies spec §5. Only constructible through validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AeadCiphertext(Vec<u8>);

impl AeadCiphertext {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<Vec<u8>> for AeadCiphertext {
    type Error = Error;

    fn try_from(bytes: Vec<u8>) -> Result<Self, Error> {
        let body = bytes
            .len()
            .checked_sub(AEAD_TAG_LEN)
            .ok_or(Error::BadCiphertextLength)?;
        if bytes.len() < MIN_AEAD_LEN || body.checked_rem(PADDING_BLOCK) != Some(0) {
            return Err(Error::BadCiphertextLength);
        }
        Ok(Self(bytes))
    }
}

/// A parsed message. The PREKEY/NORMAL split encodes the "no KEM downgrade" rule of spec §4:
/// a PREKEY message cannot carry a ratchet `ct`, a NORMAL message always does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Prekey {
        prekey: Box<PrekeyHeader>,
        ratchet: RatchetHeader,
        aead_ct: AeadCiphertext,
    },
    Normal {
        ratchet: RatchetHeader,
        kem_ct: Box<[u8; MLKEM768_CT_LEN]>,
        aead_ct: AeadCiphertext,
    },
}

impl Message {
    /// Parses untrusted bytes. Never panics.
    pub fn parse(input: &[u8]) -> Result<Self, Error> {
        if input.len() > MAX_MESSAGE_LEN {
            return Err(Error::TooLarge);
        }
        let mut r = Reader::new(input);
        if r.u8()? != VERSION {
            return Err(Error::UnknownVersion);
        }
        match r.u8()? {
            TYPE_PREKEY => {
                let prekey = Box::new(PrekeyHeader {
                    ik_ed25519: r.key(KeyType::Ed25519)?,
                    ik_mldsa65: r.key(KeyType::MlDsa65)?,
                    ik_dh: r.key(KeyType::X25519)?,
                    spk_id: r.u32()?,
                    pqspk_id: r.u32()?,
                    ek_a: r.key(KeyType::X25519)?,
                    ct_pq: r.array()?,
                });
                let ratchet = RatchetHeader {
                    dh: r.key(KeyType::X25519)?,
                    ek: r.key(KeyType::MlKem768)?,
                    pn: r.u32()?,
                    n: r.u32()?,
                };
                let aead_ct = AeadCiphertext::try_from(r.rest().to_vec())?;
                Ok(Message::Prekey {
                    prekey,
                    ratchet,
                    aead_ct,
                })
            }
            TYPE_NORMAL => {
                let dh = r.key(KeyType::X25519)?;
                let ek = r.key(KeyType::MlKem768)?;
                let kem_ct = Box::new(r.array()?);
                let ratchet = RatchetHeader {
                    dh,
                    ek,
                    pn: r.u32()?,
                    n: r.u32()?,
                };
                let aead_ct = AeadCiphertext::try_from(r.rest().to_vec())?;
                Ok(Message::Normal {
                    ratchet,
                    kem_ct,
                    aead_ct,
                })
            }
            _ => Err(Error::UnknownType),
        }
    }

    /// Every byte before the AEAD ciphertext. The AEAD associated data is `TH || header_bytes`
    /// (spec §5), so version, type and all header fields are authenticated.
    pub fn header_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(VERSION);
        match self {
            Message::Prekey {
                prekey, ratchet, ..
            } => {
                out.push(TYPE_PREKEY);
                put_key(&mut out, KeyType::Ed25519, &prekey.ik_ed25519);
                put_key(&mut out, KeyType::MlDsa65, &prekey.ik_mldsa65);
                put_key(&mut out, KeyType::X25519, &prekey.ik_dh);
                put_u32(&mut out, prekey.spk_id);
                put_u32(&mut out, prekey.pqspk_id);
                put_key(&mut out, KeyType::X25519, &prekey.ek_a);
                out.extend_from_slice(&prekey.ct_pq);
                put_key(&mut out, KeyType::X25519, &ratchet.dh);
                put_key(&mut out, KeyType::MlKem768, &ratchet.ek);
                put_u32(&mut out, ratchet.pn);
                put_u32(&mut out, ratchet.n);
            }
            Message::Normal {
                ratchet, kem_ct, ..
            } => {
                out.push(TYPE_NORMAL);
                put_key(&mut out, KeyType::X25519, &ratchet.dh);
                put_key(&mut out, KeyType::MlKem768, &ratchet.ek);
                out.extend_from_slice(kem_ct.as_slice());
                put_u32(&mut out, ratchet.pn);
                put_u32(&mut out, ratchet.n);
            }
        }
        out
    }

    pub fn aead_ciphertext(&self) -> &AeadCiphertext {
        match self {
            Message::Prekey { aead_ct, .. } | Message::Normal { aead_ct, .. } => aead_ct,
        }
    }

    /// Serializes the message. Fails only if the result would exceed `MAX_MESSAGE_LEN`.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = self.header_bytes();
        out.extend_from_slice(self.aead_ciphertext().as_bytes());
        if out.len() > MAX_MESSAGE_LEN {
            return Err(Error::TooLarge);
        }
        Ok(out)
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

    const PREKEY_FIXED_LEN: usize = 2
        + (1 + ED25519_LEN)
        + (1 + MLDSA65_PK_LEN)
        + (1 + X25519_LEN)
        + 4
        + 4
        + (1 + X25519_LEN)
        + MLKEM768_CT_LEN
        + (1 + X25519_LEN)
        + (1 + MLKEM768_EK_LEN)
        + 4
        + 4;
    const NORMAL_FIXED_LEN: usize =
        2 + (1 + X25519_LEN) + (1 + MLKEM768_EK_LEN) + MLKEM768_CT_LEN + 4 + 4;

    fn ratchet(fill: u8) -> RatchetHeader {
        RatchetHeader {
            dh: [fill; X25519_LEN],
            ek: [fill.wrapping_add(1); MLKEM768_EK_LEN],
            pn: 7,
            n: 9,
        }
    }

    fn sample_normal() -> Message {
        Message::Normal {
            ratchet: ratchet(0x10),
            kem_ct: Box::new([0x33; MLKEM768_CT_LEN]),
            aead_ct: AeadCiphertext::try_from(vec![0x44; MIN_AEAD_LEN]).unwrap(),
        }
    }

    fn sample_prekey() -> Message {
        Message::Prekey {
            prekey: Box::new(PrekeyHeader {
                ik_ed25519: [0xa1; ED25519_LEN],
                ik_mldsa65: [0xa2; MLDSA65_PK_LEN],
                ik_dh: [0xa3; X25519_LEN],
                spk_id: 0x0102_0304,
                pqspk_id: 0x0506_0708,
                ek_a: [0xa4; X25519_LEN],
                ct_pq: [0xa5; MLKEM768_CT_LEN],
            }),
            ratchet: ratchet(0x20),
            aead_ct: AeadCiphertext::try_from(vec![0x55; MIN_AEAD_LEN + 256]).unwrap(),
        }
    }

    /// Known bytes built by hand from the spec table, independently of the encoder.
    #[test]
    fn normal_message_known_bytes() {
        let mut b = vec![0x01, 0x02];
        b.push(0x01);
        b.extend([0x11; 32]);
        b.push(0x02);
        b.extend([0x22; 1184]);
        b.extend([0x33; 1088]);
        b.extend([0x00, 0x00, 0x00, 0x05]); // pn
        b.extend([0x00, 0x00, 0x01, 0x00]); // n
        b.extend([0x44; 272]);
        assert_eq!(b.len(), 2588);

        let m = Message::parse(&b).unwrap();
        let Message::Normal {
            ratchet,
            kem_ct,
            aead_ct,
        } = &m
        else {
            panic!("expected NORMAL");
        };
        assert_eq!(ratchet.dh, [0x11; 32]);
        assert_eq!(ratchet.ek, [0x22; 1184]);
        assert_eq!(**kem_ct, [0x33; 1088]);
        assert_eq!((ratchet.pn, ratchet.n), (5, 256));
        assert_eq!(aead_ct.as_bytes(), &[0x44; 272][..]);
        assert_eq!(m.encode().unwrap(), b);
        assert_eq!(m.header_bytes(), b[..b.len() - 272]);
    }

    /// Fuzzing seeds are generated by a separate script from the spec layout: they are an
    /// independent known-answer check of the parser.
    #[test]
    fn fuzz_seeds_parse_and_round_trip() {
        for seed in [
            &include_bytes!("../../../fuzz/seeds/wire_parse/normal.bin")[..],
            &include_bytes!("../../../fuzz/seeds/wire_parse/prekey.bin")[..],
        ] {
            let m = Message::parse(seed).unwrap();
            assert_eq!(m.encode().unwrap(), seed);
        }
    }

    #[test]
    fn prekey_message_known_layout() {
        let m = sample_prekey();
        let b = m.encode().unwrap();
        assert_eq!(b.len(), PREKEY_FIXED_LEN + MIN_AEAD_LEN + 256);
        assert_eq!(&b[..2], &[0x01, 0x01]);
        assert_eq!(b[2], 0x03); // enc(IK_sig.ed25519)
        assert_eq!(b[2 + 33], 0x04); // enc(IK_sig.mldsa65)
        let ids = 2 + 33 + 1953 + 33;
        assert_eq!(&b[ids..ids + 8], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(Message::parse(&b).unwrap(), m);
    }

    #[test]
    fn fixed_sizes_match_spec() {
        assert_eq!(NORMAL_FIXED_LEN, 2316);
        assert_eq!(PREKEY_FIXED_LEN, 4376);
        assert_eq!(sample_normal().header_bytes().len(), NORMAL_FIXED_LEN);
        assert_eq!(sample_prekey().header_bytes().len(), PREKEY_FIXED_LEN);
    }

    #[test]
    fn rejects_bad_version_and_type() {
        let mut b = sample_normal().encode().unwrap();
        b[0] = 0x02;
        assert_eq!(Message::parse(&b), Err(Error::UnknownVersion));
        b[0] = 0x00;
        assert_eq!(Message::parse(&b), Err(Error::UnknownVersion));
        b[0] = VERSION;
        for t in [0x00, 0x03, 0xff] {
            b[1] = t;
            assert_eq!(Message::parse(&b), Err(Error::UnknownType));
        }
    }

    #[test]
    fn rejects_wrong_key_types() {
        let b = sample_normal().encode().unwrap();
        // dh at offset 2 must be X25519; ek at offset 35 must be ML-KEM-768.
        for (offset, wrong) in [(2, 0x02), (2, 0x03), (35, 0x01), (35, 0x04)] {
            let mut m = b.clone();
            m[offset] = wrong;
            assert_eq!(
                Message::parse(&m),
                Err(Error::WrongKeyType),
                "offset {offset}"
            );
        }
        let p = sample_prekey().encode().unwrap();
        for offset in [2, 2 + 33, 2 + 33 + 1953, 2 + 33 + 1953 + 33 + 8] {
            let mut m = p.clone();
            m[offset] ^= 0x07;
            assert_eq!(
                Message::parse(&m),
                Err(Error::WrongKeyType),
                "offset {offset}"
            );
        }
    }

    #[test]
    fn rejects_prekey_type_on_normal_layout() {
        // Downgrade attempt: relabel a NORMAL message as PREKEY. Layout no longer matches.
        let mut b = sample_normal().encode().unwrap();
        b[1] = TYPE_PREKEY;
        assert!(Message::parse(&b).is_err());
    }

    #[test]
    fn rejects_every_truncation_of_fixed_part() {
        let b = sample_normal().encode().unwrap();
        for len in 0..NORMAL_FIXED_LEN {
            assert_eq!(
                Message::parse(&b[..len]),
                Err(Error::Truncated),
                "len {len}"
            );
        }
        let p = sample_prekey().encode().unwrap();
        for len in 0..PREKEY_FIXED_LEN {
            assert!(Message::parse(&p[..len]).is_err(), "len {len}");
        }
    }

    #[test]
    fn ciphertext_length_rules() {
        let header = sample_normal().header_bytes();
        let with_ct = |n: usize| {
            let mut b = header.clone();
            b.extend(vec![0u8; n]);
            Message::parse(&b)
        };
        for bad in [0, 1, 16, 271, 273, 527, 529] {
            assert_eq!(with_ct(bad), Err(Error::BadCiphertextLength), "len {bad}");
        }
        for good in [272, 528, 784] {
            assert!(with_ct(good).is_ok(), "len {good}");
        }
    }

    #[test]
    fn rejects_oversized_input() {
        let header = sample_normal().header_bytes();
        // Largest valid ciphertext fitting in 64 KiB, then one block more.
        let max_ct = (MAX_MESSAGE_LEN - header.len() - AEAD_TAG_LEN) / PADDING_BLOCK
            * PADDING_BLOCK
            + AEAD_TAG_LEN;
        let mut b = header.clone();
        b.extend(vec![0u8; max_ct]);
        assert!(Message::parse(&b).is_ok());
        b.extend(vec![0u8; PADDING_BLOCK]);
        assert_eq!(Message::parse(&b), Err(Error::TooLarge));

        let too_big = Message::Normal {
            ratchet: ratchet(1),
            kem_ct: Box::new([0; MLKEM768_CT_LEN]),
            aead_ct: AeadCiphertext::try_from(vec![0; max_ct + PADDING_BLOCK]).unwrap(),
        };
        assert_eq!(too_big.encode(), Err(Error::TooLarge));
    }

    fn bytes<const N: usize>() -> impl Strategy<Value = [u8; N]> {
        prop::collection::vec(any::<u8>(), N).prop_map(|v| v.try_into().unwrap())
    }

    fn aead() -> impl Strategy<Value = AeadCiphertext> {
        (1usize..=4, any::<u8>()).prop_map(|(blocks, fill)| {
            AeadCiphertext::try_from(vec![fill; blocks * PADDING_BLOCK + AEAD_TAG_LEN]).unwrap()
        })
    }

    fn ratchet_strategy() -> impl Strategy<Value = RatchetHeader> {
        (bytes::<32>(), bytes::<1184>(), any::<u32>(), any::<u32>())
            .prop_map(|(dh, ek, pn, n)| RatchetHeader { dh, ek, pn, n })
    }

    fn message() -> impl Strategy<Value = Message> {
        let normal =
            (ratchet_strategy(), bytes::<1088>(), aead()).prop_map(|(ratchet, kem_ct, aead_ct)| {
                Message::Normal {
                    ratchet,
                    kem_ct: Box::new(kem_ct),
                    aead_ct,
                }
            });
        let prekey = (
            (bytes::<32>(), bytes::<1952>(), bytes::<32>()),
            (any::<u32>(), any::<u32>(), bytes::<32>(), bytes::<1088>()),
            ratchet_strategy(),
            aead(),
        )
            .prop_map(
                |(
                    (ik_ed25519, ik_mldsa65, ik_dh),
                    (spk_id, pqspk_id, ek_a, ct_pq),
                    ratchet,
                    aead_ct,
                )| {
                    Message::Prekey {
                        prekey: Box::new(PrekeyHeader {
                            ik_ed25519,
                            ik_mldsa65,
                            ik_dh,
                            spk_id,
                            pqspk_id,
                            ek_a,
                            ct_pq,
                        }),
                        ratchet,
                        aead_ct,
                    }
                },
            );
        prop_oneof![normal, prekey]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn round_trip(m in message()) {
            let b = m.encode().unwrap();
            prop_assert_eq!(Message::parse(&b).unwrap(), m);
        }

        /// Arbitrary bytes never panic, and anything accepted is canonical.
        #[test]
        fn arbitrary_bytes_never_panic(b in prop::collection::vec(any::<u8>(), 0..6000)) {
            if let Ok(m) = Message::parse(&b) {
                prop_assert_eq!(m.encode().unwrap(), b);
            }
        }

        /// Mutations of valid messages: either rejected, or parsed canonically.
        #[test]
        fn mutated_messages_are_canonical_or_rejected(
            m in message(),
            idx in any::<prop::sample::Index>(),
            xor in 1u8..,
            cut in any::<prop::sample::Index>(),
        ) {
            let mut b = m.encode().unwrap();
            let i = idx.index(b.len());
            b[i] ^= xor;
            if let Ok(p) = Message::parse(&b) {
                prop_assert_eq!(p.encode().unwrap(), b.clone());
            }
            b.truncate(cut.index(b.len()));
            if let Ok(p) = Message::parse(&b) {
                prop_assert_eq!(p.encode().unwrap(), b);
            }
        }
    }
}
