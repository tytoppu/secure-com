//! Key derivations — spec §1 "Key derivations (normative)".
//!
//! HKDF-SHA-512 (RFC 5869) and HMAC-SHA-512 only; no custom construction. Every output secret
//! is returned in a zeroizing buffer, and multi-part inputs are fed incrementally so no
//! concatenated copy of secret material is left in memory.

use hkdf::{Hkdf, HkdfExtract};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha512;
use zeroize::Zeroizing;

pub type Secret32 = Zeroizing<[u8; 32]>;

pub const HASH_LEN: usize = 64;
pub const NONCE_LEN: usize = 24;

const LABEL_X3DH: &[u8] = b"secure-com/x3dh/v1";
const LABEL_RK: &[u8] = b"secure-com/rk/v1";
const LABEL_MSG: &[u8] = b"secure-com/msg/v1";
/// `Z(64)`: explicit all-zero salt (spec §1).
const ZERO_SALT: [u8; HASH_LEN] = [0; HASH_LEN];
/// Prefix of the handshake IKM, as in X3DH/PQXDH (`0xFF * 32` for X25519).
const X3DH_PREFIX: [u8; 32] = [0xff; 32];

/// HKDF-SHA-512 with IKM and info given as parts (concatenated, in order).
fn hkdf<const L: usize>(salt: &[u8], ikm: &[&[u8]], info: &[&[u8]]) -> Zeroizing<[u8; L]> {
    let mut extract = HkdfExtract::<Sha512>::new(Some(salt));
    for part in ikm {
        extract.input_ikm(part);
    }
    let (_prk, hkdf): (_, Hkdf<Sha512>) = extract.finalize();
    let mut okm = Zeroizing::new([0u8; L]);
    hkdf.expand_multi_info(info, okm.as_mut())
        .expect("output lengths used here are far below the HKDF limit");
    okm
}

fn hmac_sha512(key: &[u8], data: &[u8]) -> Zeroizing<[u8; HASH_LEN]> {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let mut out = Zeroizing::new([0u8; HASH_LEN]);
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

fn split<const A: usize, const B: usize, const L: usize>(
    okm: &Zeroizing<[u8; L]>,
) -> (Zeroizing<[u8; A]>, Zeroizing<[u8; B]>) {
    const { assert!(A + B == L) };
    let (a, b) = okm.split_at(A);
    let mut first = Zeroizing::new([0u8; A]);
    let mut second = Zeroizing::new([0u8; B]);
    first.copy_from_slice(a);
    second.copy_from_slice(b);
    (first, second)
}

/// Handshake (spec §3): `SK = HKDF(Z(64), 0xFF*32 || DH1 || DH2 || DH3 || ss_pq,
/// "secure-com/x3dh/v1" || TH, 32)`. `SK` is the first root key.
pub fn handshake_root_key(
    dh1: &[u8; 32],
    dh2: &[u8; 32],
    dh3: &[u8; 32],
    ss_pq: &[u8; 32],
    th: &[u8; HASH_LEN],
) -> Secret32 {
    hkdf(
        &ZERO_SALT,
        &[&X3DH_PREFIX, dh1, dh2, dh3, ss_pq],
        &[LABEL_X3DH, th],
    )
}

/// `KDF_RK` (spec §4): returns `(new RK, CK)`. `ss = None` means no KEM in this step and is
/// encoded as `Z(32)`, so the input length never changes (spec §1).
pub fn kdf_rk(
    rk: &[u8; 32],
    dh_out: &[u8; 32],
    ss: Option<&[u8; 32]>,
    hh: &[u8; HASH_LEN],
) -> (Secret32, Secret32) {
    let ss = ss.unwrap_or(&[0; 32]);
    let okm = hkdf::<64>(rk, &[dh_out, ss], &[LABEL_RK, hh]);
    split::<32, 32, 64>(&okm)
}

/// `KDF_CK` (spec §4): returns `(MK, next CK)`. The caller must erase the old `CK`.
pub fn kdf_ck(ck: &[u8; 32]) -> (Secret32, Secret32) {
    let mk = hmac_sha512(ck, &[0x01]);
    let next = hmac_sha512(ck, &[0x02]);
    (split::<32, 32, 64>(&mk).0, split::<32, 32, 64>(&next).0)
}

/// Message key expansion (spec §1): `(AEAD key, nonce)`. Each `MK` encrypts exactly one
/// message, so the derived nonce is never reused with the same key.
pub fn message_key(mk: &[u8; 32]) -> (Secret32, [u8; NONCE_LEN]) {
    let okm = hkdf::<56>(&ZERO_SALT, &[mk], &[LABEL_MSG]);
    let (key, nonce) = split::<32, NONCE_LEN, 56>(&okm);
    (key, *nonce)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;
    use sha2::Sha256;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn to_hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn hmac256(key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut m = Hmac::<Sha256>::new_from_slice(key).unwrap();
        m.update(data);
        m.finalize().into_bytes().to_vec()
    }

    fn hmac512(key: &[u8], data: &[u8]) -> Vec<u8> {
        hmac_sha512(key, data).to_vec()
    }

    /// HKDF written directly from RFC 5869 §2.2–2.3, independent of the `hkdf` crate.
    fn reference_hkdf(
        hmac: fn(&[u8], &[u8]) -> Vec<u8>,
        salt: &[u8],
        ikm: &[u8],
        info: &[u8],
        len: usize,
    ) -> Vec<u8> {
        let prk = hmac(salt, ikm);
        let (mut okm, mut t) = (Vec::new(), Vec::new());
        let mut counter = 1u8;
        while okm.len() < len {
            t = hmac(&prk, &[&t[..], info, &[counter]].concat());
            okm.extend_from_slice(&t);
            counter += 1;
        }
        okm.truncate(len);
        okm
    }

    /// RFC 4231 test cases 1 and 2, HMAC-SHA-512.
    #[test]
    fn hmac_sha512_rfc4231() {
        assert_eq!(
            to_hex(&hmac512(&[0x0b; 20], b"Hi There")),
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde\
             daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
        );
        assert_eq!(
            to_hex(&hmac512(b"Jefe", b"what do ya want for nothing?")),
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
             9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
        );
    }

    /// RFC 5869 test case 1 validates the reference HKDF used below.
    #[test]
    fn reference_hkdf_rfc5869() {
        let okm = reference_hkdf(
            hmac256,
            &hex("000102030405060708090a0b0c"),
            &[0x0b; 22],
            &hex("f0f1f2f3f4f5f6f7f8f9"),
            42,
        );
        assert_eq!(
            to_hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    /// Each derivation equals the spec formula computed with the reference HKDF/HMAC: checks
    /// salts, labels, concatenation order and output split.
    #[test]
    fn derivations_match_spec_formulas() {
        let (a, b, c, d) = ([1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32]);
        let th = [5u8; 64];

        let sk = handshake_root_key(&a, &b, &c, &d, &th);
        let ikm = [&[0xff; 32][..], &a, &b, &c, &d].concat();
        let info = [LABEL_X3DH, &th].concat();
        assert_eq!(sk[..], reference_hkdf(hmac512, &[0; 64], &ikm, &info, 32));

        let (rk, ck) = kdf_rk(&a, &b, Some(&c), &th);
        let okm = reference_hkdf(hmac512, &a, &[b, c].concat(), &[LABEL_RK, &th].concat(), 64);
        assert_eq!(
            (rk[..].to_vec(), ck[..].to_vec()),
            (okm[..32].to_vec(), okm[32..].to_vec())
        );

        let (mk, next) = kdf_ck(&a);
        assert_eq!(mk[..], hmac512(&a, &[1])[..32]);
        assert_eq!(next[..], hmac512(&a, &[2])[..32]);

        let (key, nonce) = message_key(&a);
        let okm = reference_hkdf(hmac512, &[0; 64], &a, LABEL_MSG, 56);
        assert_eq!(key[..], okm[..32]);
        assert_eq!(nonce[..], okm[32..]);
    }

    #[test]
    fn absent_kem_secret_is_32_zero_bytes() {
        let (rk1, ck1) = kdf_rk(&[1; 32], &[2; 32], None, &[3; 64]);
        let (rk2, ck2) = kdf_rk(&[1; 32], &[2; 32], Some(&[0; 32]), &[3; 64]);
        assert_eq!((*rk1, *ck1), (*rk2, *ck2));
    }

    #[test]
    fn every_input_changes_the_output() {
        let base = kdf_rk(&[1; 32], &[2; 32], Some(&[3; 32]), &[4; 64]);
        for other in [
            kdf_rk(&[9; 32], &[2; 32], Some(&[3; 32]), &[4; 64]),
            kdf_rk(&[1; 32], &[9; 32], Some(&[3; 32]), &[4; 64]),
            kdf_rk(&[1; 32], &[2; 32], Some(&[9; 32]), &[4; 64]),
            kdf_rk(&[1; 32], &[2; 32], Some(&[3; 32]), &[9; 64]),
        ] {
            assert_ne!(*base.0, *other.0);
            assert_ne!(*base.1, *other.1);
        }
        let (mk, next) = kdf_ck(&[1; 32]);
        assert_ne!(*mk, *next);
        assert_ne!(*base.0, *base.1);
    }

    /// Regression vectors: computed once by this implementation and frozen. They are not
    /// external vectors; they detect any accidental change of a derivation (spec §1).
    #[test]
    fn regression_vectors() {
        let sk = handshake_root_key(&[1; 32], &[2; 32], &[3; 32], &[4; 32], &[5; 64]);
        let (rk, ck) = kdf_rk(&[1; 32], &[2; 32], None, &[3; 64]);
        let (mk, next) = kdf_ck(&[1; 32]);
        let (key, nonce) = message_key(&[1; 32]);
        let got = [
            to_hex(&*sk),
            to_hex(&*rk),
            to_hex(&*ck),
            to_hex(&*mk),
            to_hex(&*next),
            to_hex(&*key),
            to_hex(&nonce),
        ];
        assert_eq!(
            got, REGRESSION,
            "a derivation changed: update the spec first"
        );
    }

    const REGRESSION: [&str; 7] = [
        "6fd206740f4847a454d602dbf994af803b0b057456a8621d91ee96051ad578bd",
        "fa92508b83d34ceee686fe1867bd20845e087e4a3f0de8f57a480e2ace8d1a76",
        "031014d4092120717af08ab12947dad4edd51d8ecaedf6718bb36c84a33bf93c",
        "7c75da6c9f792a6aaf59042e8b5e105d42232f2c20d9ee2cadcfcbd39bbc10ae",
        "42eec83e6492db17ace3ce3692d30361ffeadbf3e0a5412e1653c47f40fb0cd3",
        "e506317cc4988bb791e18642c83306daed5c4dc58ae4f91cfcb6f463789f7491",
        "b1a9073ffda6af3240c57dab6d2d1296210239bbe2c71cb3",
    ];
}
