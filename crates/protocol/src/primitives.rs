//! Thin wrappers over the audited primitive libraries — spec §1 "Primitive usage rules".
//!
//! The rest of the crate never calls a primitive library directly: the rules (contributory
//! X25519, strict Ed25519, hedged ML-DSA, ML-KEM `ek` check, seeds in zeroizing memory) are
//! enforced here, once.
//!
//! Limit (best effort): the libraries take some secrets by value (`[u8; N]`), so short-lived
//! copies can remain on the stack; owned buffers and expanded keys are erased.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use libcrux_ml_dsa::ml_dsa_65::{self, MLDSA65Signature, MLDSA65VerificationKey};
use libcrux_ml_kem::mlkem768::{self, MlKem768Ciphertext, MlKem768PublicKey};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::encoding::{ED25519_LEN, MLDSA65_PK_LEN, MLKEM768_CT_LEN, MLKEM768_EK_LEN, X25519_LEN};
use crate::error::Error;
use crate::kdf::Secret32;

pub const ED25519_SIG_LEN: usize = 64;
pub const MLDSA65_SIG_LEN: usize = 3309;
pub const MLKEM768_SEED_LEN: usize = 64;

/// Fills a zeroizing buffer from the OS CSPRNG.
pub fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, Error> {
    let mut out = Zeroizing::new([0u8; N]);
    getrandom::fill(out.as_mut()).map_err(|_| Error::Randomness)?;
    Ok(out)
}

// ---------------------------------------------------------------- X25519

pub fn x25519_public(secret: &[u8; 32]) -> [u8; X25519_LEN] {
    PublicKey::from(&StaticSecret::from(*secret)).to_bytes()
}

/// X25519 DH. Rejects a non-contributory result (low-order peer key, spec §1).
pub fn x25519(secret: &[u8; 32], peer: &[u8; X25519_LEN]) -> Result<Secret32, Error> {
    let shared = StaticSecret::from(*secret).diffie_hellman(&PublicKey::from(*peer));
    if !shared.was_contributory() {
        return Err(Error::InvalidKey);
    }
    Ok(Zeroizing::new(shared.to_bytes()))
}

// ---------------------------------------------------------------- Ed25519

pub fn ed25519_public(seed: &[u8; 32]) -> [u8; ED25519_LEN] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

pub fn ed25519_sign(seed: &[u8; 32], message: &[u8]) -> [u8; ED25519_SIG_LEN] {
    SigningKey::from_bytes(seed).sign(message).to_bytes()
}

/// Strict verification (RFC 8032 checks, rejects small-order keys and non-canonical `S`).
pub fn ed25519_verify(
    public: &[u8; ED25519_LEN],
    message: &[u8],
    signature: &[u8; ED25519_SIG_LEN],
) -> Result<(), Error> {
    let key = VerifyingKey::from_bytes(public).map_err(|_| Error::InvalidKey)?;
    key.verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| Error::BadSignature)
}

// ---------------------------------------------------------------- ML-DSA-65

pub fn mldsa65_public(seed: &[u8; 32]) -> Box<[u8; MLDSA65_PK_LEN]> {
    let mut pair = ml_dsa_65::generate_key_pair(*seed);
    pair.signing_key.as_ref_mut().zeroize();
    Box::new(*pair.verification_key.as_ref())
}

/// Hedged signing (FIPS 204) with an empty context; `randomness` must be fresh.
pub fn mldsa65_sign(
    seed: &[u8; 32],
    message: &[u8],
    randomness: &[u8; 32],
) -> Result<Box<[u8; MLDSA65_SIG_LEN]>, Error> {
    let mut pair = ml_dsa_65::generate_key_pair(*seed);
    let signature = ml_dsa_65::sign(&pair.signing_key, message, b"", *randomness);
    pair.signing_key.as_ref_mut().zeroize();
    let signature = signature.map_err(|_| Error::Signing)?;
    Ok(Box::new(*signature.as_ref()))
}

pub fn mldsa65_verify(
    public: &[u8; MLDSA65_PK_LEN],
    message: &[u8],
    signature: &[u8; MLDSA65_SIG_LEN],
) -> Result<(), Error> {
    ml_dsa_65::verify(
        &MLDSA65VerificationKey::new(*public),
        message,
        b"",
        &MLDSA65Signature::new(*signature),
    )
    .map_err(|_| Error::BadSignature)
}

// ---------------------------------------------------------------- ML-KEM-768

/// Encapsulation key derived from the 64-byte seed `d || z` (FIPS 203 KeyGen_internal).
pub fn mlkem768_public(seed: &[u8; MLKEM768_SEED_LEN]) -> Box<[u8; MLKEM768_EK_LEN]> {
    let (sk, pk) = mlkem768::generate_key_pair(*seed).into_parts();
    erase_mlkem_private_key(sk);
    Box::new(*pk.as_slice())
}

/// FIPS 203 §7.2 encapsulation key check (spec §1).
pub fn mlkem768_check(ek: &[u8; MLKEM768_EK_LEN]) -> Result<(), Error> {
    if mlkem768::validate_public_key(&MlKem768PublicKey::from(ek)) {
        Ok(())
    } else {
        Err(Error::InvalidKey)
    }
}

/// Checks `ek`, then encapsulates with explicit randomness `m`.
pub fn mlkem768_encapsulate(
    ek: &[u8; MLKEM768_EK_LEN],
    randomness: &[u8; 32],
) -> Result<(Box<[u8; MLKEM768_CT_LEN]>, Secret32), Error> {
    mlkem768_check(ek)?;
    let (ct, ss) = mlkem768::encapsulate(&MlKem768PublicKey::from(ek), *randomness);
    Ok((Box::new(*ct.as_slice()), Zeroizing::new(ss)))
}

/// Decapsulates with the key regenerated from its seed; the expanded key is erased.
/// ML-KEM uses implicit rejection: a bad `ct` yields an unrelated secret, never an error.
pub fn mlkem768_decapsulate(
    seed: &[u8; MLKEM768_SEED_LEN],
    ct: &[u8; MLKEM768_CT_LEN],
) -> Secret32 {
    let (sk, _pk) = mlkem768::generate_key_pair(*seed).into_parts();
    let ss = Zeroizing::new(mlkem768::decapsulate(&sk, &MlKem768Ciphertext::from(ct)));
    erase_mlkem_private_key(sk);
    ss
}

fn erase_mlkem_private_key(sk: mlkem768::MlKem768PrivateKey) {
    let mut raw: [u8; 2400] = sk.into();
    raw.zeroize();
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

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        let v: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        v.try_into().unwrap()
    }

    /// RFC 7748 §6.1.
    #[test]
    fn x25519_rfc7748() {
        let a: [u8; 32] = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let b: [u8; 32] = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let a_pub: [u8; 32] =
            hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let b_pub: [u8; 32] =
            hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared: [u8; 32] =
            hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(x25519_public(&a), a_pub);
        assert_eq!(x25519_public(&b), b_pub);
        assert_eq!(*x25519(&a, &b_pub).unwrap(), shared);
        assert_eq!(*x25519(&b, &a_pub).unwrap(), shared);
    }

    #[test]
    fn x25519_rejects_low_order_points() {
        let mut one = [0u8; 32];
        one[0] = 1;
        for point in [[0u8; 32], one] {
            assert_eq!(x25519(&[7; 32], &point), Err(Error::InvalidKey));
        }
    }

    /// RFC 8032 §7.1, test 1 (empty message).
    #[test]
    fn ed25519_rfc8032() {
        let seed: [u8; 32] =
            hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let public: [u8; 32] =
            hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let sig: [u8; 64] = hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        );
        assert_eq!(ed25519_public(&seed), public);
        assert_eq!(ed25519_sign(&seed, b""), sig);
        assert!(ed25519_verify(&public, b"", &sig).is_ok());
        assert_eq!(
            ed25519_verify(&public, b"x", &sig),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn ed25519_rejects_non_canonical_s() {
        let seed = [3u8; 32];
        let public = ed25519_public(&seed);
        let mut sig = ed25519_sign(&seed, b"m");
        // Add the group order L to S: same value mod L, but non-canonical encoding.
        let l: [u8; 32] = hex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = u16::from(sig[32 + i]) + u16::from(l[i]) + carry;
            sig[32 + i] = sum as u8;
            carry = sum >> 8;
        }
        assert!(ed25519_verify(&public, b"m", &sig).is_err());
    }

    #[test]
    fn mldsa65_sign_verify_and_reject() {
        let seed = [9u8; 32];
        let public = mldsa65_public(&seed);
        let sig = mldsa65_sign(&seed, b"hello", &[1; 32]).unwrap();
        assert!(mldsa65_verify(&public, b"hello", &sig).is_ok());
        assert_eq!(
            mldsa65_verify(&public, b"hellp", &sig),
            Err(Error::BadSignature)
        );
        let mut bad = sig.clone();
        bad[100] ^= 1;
        assert_eq!(
            mldsa65_verify(&public, b"hello", &bad),
            Err(Error::BadSignature)
        );
        // Hedged: fresh randomness gives a different, still valid signature.
        let sig2 = mldsa65_sign(&seed, b"hello", &[2; 32]).unwrap();
        assert_ne!(sig, sig2);
        assert!(mldsa65_verify(&public, b"hello", &sig2).is_ok());
    }

    #[test]
    fn mlkem768_round_trip_and_implicit_rejection() {
        let seed = [5u8; 64];
        let ek = mlkem768_public(&seed);
        let (ct, ss) = mlkem768_encapsulate(&ek, &[6; 32]).unwrap();
        assert_eq!(*mlkem768_decapsulate(&seed, &ct), *ss);
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert_ne!(*mlkem768_decapsulate(&seed, &bad), *ss);
    }

    #[test]
    fn mlkem768_rejects_invalid_ek() {
        // 12-bit coefficients 0xFFF = 4095 >= q = 3329: fails the FIPS 203 modulus check.
        let bad = [0xffu8; MLKEM768_EK_LEN];
        assert_eq!(mlkem768_check(&bad), Err(Error::InvalidKey));
        assert!(mlkem768_encapsulate(&bad, &[0; 32]).is_err());
    }

    #[test]
    fn os_randomness_differs() {
        assert_ne!(*random::<32>().unwrap(), *random::<32>().unwrap());
    }

    // Differential known-answer tests against RustCrypto's independent implementations: the
    // same seeds must give byte-identical keys, ciphertexts, secrets and signatures.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(16))]

        #[test]
        fn mlkem768_matches_rustcrypto(seed in any::<[u8; 32]>(), z in any::<[u8; 32]>(), m in any::<[u8; 32]>()) {
            use ml_kem::{MlKem768, KeyExport, Seed};
            use ml_kem::kem::Decapsulate;

            let mut dz = [0u8; 64];
            dz[..32].copy_from_slice(&seed);
            dz[32..].copy_from_slice(&z);
            let ours_ek = mlkem768_public(&dz);
            let theirs_dk = ml_kem::DecapsulationKey::<MlKem768>::from_seed(Seed::from(dz));
            let theirs_ek = theirs_dk.encapsulation_key();
            prop_assert_eq!(&ours_ek[..], &theirs_ek.to_bytes()[..]);

            let (ours_ct, ours_ss) = mlkem768_encapsulate(&ours_ek, &m).unwrap();
            let (theirs_ct, theirs_ss) = theirs_ek.encapsulate_deterministic(&m.into());
            prop_assert_eq!(&ours_ct[..], &theirs_ct[..]);
            prop_assert_eq!(&ours_ss[..], &theirs_ss[..]);
            let theirs_dec = theirs_dk.decapsulate(&theirs_ct);
            prop_assert_eq!(&mlkem768_decapsulate(&dz, &ours_ct)[..], &theirs_dec[..]);
        }

        #[test]
        fn mldsa65_matches_rustcrypto(xi in any::<[u8; 32]>(), msg in prop::collection::vec(any::<u8>(), 0..200)) {
            use ml_dsa::{ExpandedSigningKey, MlDsa65, SigningKey, signature::{Keypair, Verifier}};

            let theirs_vk = SigningKey::<MlDsa65>::from_seed(&xi.into()).verifying_key();
            prop_assert_eq!(&mldsa65_public(&xi)[..], &theirs_vk.encode()[..]);

            // FIPS 204 deterministic variant = hedged signing with rnd = 0.
            let ours_sig = mldsa65_sign(&xi, &msg, &[0; 32]).unwrap();
            let theirs_sig = ExpandedSigningKey::<MlDsa65>::from_seed(&xi.into())
                .sign_deterministic(&msg, b"")
                .unwrap();
            prop_assert_eq!(&ours_sig[..], &theirs_sig.encode()[..]);
            prop_assert!(theirs_vk.verify(&msg, &theirs_sig).is_ok());
        }
    }
}
