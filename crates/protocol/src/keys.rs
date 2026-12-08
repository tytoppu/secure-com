//! Identity keys, signed prekeys, signature contexts, prekey bundles and fingerprints —
//! spec §2 and §6.
//!
//! Private keys are stored as seeds in zeroizing memory (spec §1) and never leave this crate.
//! Types holding private keys deliberately implement neither `Debug` nor `Clone`.

use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::encoding::{
    ED25519_LEN, KeyType, MLDSA65_PK_LEN, MLKEM768_CT_LEN, MLKEM768_EK_LEN, X25519_LEN, put_key,
    put_u32,
};
use crate::error::Error;
use crate::kdf::{HASH_LEN, Secret32};
use crate::primitives::{
    ED25519_SIG_LEN, MLDSA65_SIG_LEN, MLKEM768_SEED_LEN, ed25519_public, ed25519_sign,
    ed25519_verify, mldsa65_public, mldsa65_sign, mldsa65_verify, mlkem768_check,
    mlkem768_decapsulate, mlkem768_public, random, x25519, x25519_public,
};

const LABEL_FINGERPRINT: &[u8] = b"secure-com/fp/v1";

/// Signature context (spec §6). Every `IK_sig` signature covers `label || data`, so a
/// signature valid in one context is never valid in another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Context {
    IdentityDh,
    SignedPrekey,
    PqPrekey,
    RelayAuth,
    GroupState,
}

impl Context {
    pub const ALL: [Context; 5] = [
        Context::IdentityDh,
        Context::SignedPrekey,
        Context::PqPrekey,
        Context::RelayAuth,
        Context::GroupState,
    ];

    pub const fn label(self) -> &'static [u8] {
        match self {
            Context::IdentityDh => b"secure-com/ik-dh/v1",
            Context::SignedPrekey => b"secure-com/spk/v1",
            Context::PqPrekey => b"secure-com/pqspk/v1",
            Context::RelayAuth => b"secure-com/relay-auth/v1",
            Context::GroupState => b"secure-com/group-state/v1",
        }
    }
}

fn signed_message(context: Context, data: &[u8]) -> Vec<u8> {
    [context.label(), data].concat()
}

/// Data signed in context `IdentityDh`: `enc(IK_dh)`.
pub fn identity_dh_data(dh: &[u8; X25519_LEN]) -> Vec<u8> {
    let mut out = Vec::new();
    put_key(&mut out, KeyType::X25519, dh);
    out
}

/// Data signed in context `SignedPrekey`: `spk_id || enc(SPK)`.
pub fn signed_prekey_data(id: u32, spk: &[u8; X25519_LEN]) -> Vec<u8> {
    let mut out = Vec::new();
    put_u32(&mut out, id);
    put_key(&mut out, KeyType::X25519, spk);
    out
}

/// Data signed in context `PqPrekey`: `pqspk_id || enc(PQSPK)`.
pub fn pq_prekey_data(id: u32, ek: &[u8; MLKEM768_EK_LEN]) -> Vec<u8> {
    let mut out = Vec::new();
    put_u32(&mut out, id);
    put_key(&mut out, KeyType::MlKem768, ek);
    out
}

/// Data signed in context `RelayAuth`: `SHA-512(server_name) || device_id || nonce`, where
/// `server_name` is the host name the client expects, from its own configuration (spec §6).
pub fn relay_auth_data(server_name: &str, device_id: &[u8; 32], nonce: &[u8; 32]) -> Vec<u8> {
    let mut out = Sha512::digest(server_name.as_bytes()).to_vec();
    out.extend_from_slice(device_id);
    out.extend_from_slice(nonce);
    out
}

/// Ed25519 + ML-DSA-65 signature; both must verify (spec §1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridSignature {
    pub ed25519: [u8; ED25519_SIG_LEN],
    pub mldsa65: Box<[u8; MLDSA65_SIG_LEN]>,
}

fn hybrid_sign(
    ed_seed: &[u8; 32],
    mldsa_seed: &[u8; 32],
    context: Context,
    data: &[u8],
    randomness: &[u8; 32],
) -> Result<HybridSignature, Error> {
    let message = signed_message(context, data);
    Ok(HybridSignature {
        ed25519: ed25519_sign(ed_seed, &message),
        mldsa65: mldsa65_sign(mldsa_seed, &message, randomness)?,
    })
}

/// Public part of an identity: `IK_sig` (Ed25519 + ML-DSA-65) and `IK_dh` signed by `IK_sig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityPublic {
    pub ed25519: [u8; ED25519_LEN],
    pub mldsa65: Box<[u8; MLDSA65_PK_LEN]>,
    pub dh: [u8; X25519_LEN],
    pub dh_signature: HybridSignature,
}

impl IdentityPublic {
    /// Verifies a hybrid signature in `context`. Both signatures must be valid.
    pub fn verify(
        &self,
        context: Context,
        data: &[u8],
        signature: &HybridSignature,
    ) -> Result<(), Error> {
        let message = signed_message(context, data);
        ed25519_verify(&self.ed25519, &message, &signature.ed25519)?;
        mldsa65_verify(&self.mldsa65, &message, &signature.mldsa65)
    }

    /// Checks that `IK_dh` is signed by `IK_sig`.
    pub fn verify_dh_signature(&self) -> Result<(), Error> {
        self.verify(
            Context::IdentityDh,
            &identity_dh_data(&self.dh),
            &self.dh_signature,
        )
    }

    /// `FP = SHA-512("secure-com/fp/v1" || enc(Ed25519) || enc(ML-DSA-65) || enc(IK_dh))`.
    pub fn fingerprint(&self) -> [u8; HASH_LEN] {
        let mut encoded = Vec::new();
        put_key(&mut encoded, KeyType::Ed25519, &self.ed25519);
        put_key(&mut encoded, KeyType::MlDsa65, &self.mldsa65);
        put_key(&mut encoded, KeyType::X25519, &self.dh);
        Sha512::new()
            .chain_update(LABEL_FINGERPRINT)
            .chain_update(&encoded)
            .finalize()
            .into()
    }
}

/// Long-term identity of a device (spec §2).
pub struct IdentityKeyPair {
    ed_seed: Zeroizing<[u8; 32]>,
    mldsa_seed: Zeroizing<[u8; 32]>,
    dh_secret: Zeroizing<[u8; 32]>,
    public: IdentityPublic,
}

impl IdentityKeyPair {
    pub fn generate() -> Result<Self, Error> {
        Self::from_seeds(
            &*random::<32>()?,
            &*random::<32>()?,
            &*random::<32>()?,
            &*random::<32>()?,
        )
    }

    /// Deterministic construction, for test vectors and restoring a stored identity.
    pub fn from_seeds(
        ed_seed: &[u8; 32],
        mldsa_seed: &[u8; 32],
        dh_secret: &[u8; 32],
        sign_randomness: &[u8; 32],
    ) -> Result<Self, Error> {
        let dh = x25519_public(dh_secret);
        let dh_signature = hybrid_sign(
            ed_seed,
            mldsa_seed,
            Context::IdentityDh,
            &identity_dh_data(&dh),
            sign_randomness,
        )?;
        Ok(Self {
            ed_seed: Zeroizing::new(*ed_seed),
            mldsa_seed: Zeroizing::new(*mldsa_seed),
            dh_secret: Zeroizing::new(*dh_secret),
            public: IdentityPublic {
                ed25519: ed25519_public(ed_seed),
                mldsa65: mldsa65_public(mldsa_seed),
                dh,
                dh_signature,
            },
        })
    }

    pub fn public(&self) -> &IdentityPublic {
        &self.public
    }

    /// Hybrid signature with fresh OS randomness for ML-DSA.
    pub fn sign(&self, context: Context, data: &[u8]) -> Result<HybridSignature, Error> {
        self.sign_with_randomness(context, data, &*random::<32>()?)
    }

    pub fn sign_with_randomness(
        &self,
        context: Context,
        data: &[u8],
        randomness: &[u8; 32],
    ) -> Result<HybridSignature, Error> {
        hybrid_sign(&self.ed_seed, &self.mldsa_seed, context, data, randomness)
    }

    /// X25519 with `IK_dh` (handshake, spec §3).
    pub fn dh(&self, peer: &[u8; X25519_LEN]) -> Result<Secret32, Error> {
        x25519(&self.dh_secret, peer)
    }
}

/// X25519 signed prekey `SPK` (spec §2).
pub struct SignedPrekey {
    pub id: u32,
    secret: Zeroizing<[u8; 32]>,
    pub public: [u8; X25519_LEN],
    pub signature: HybridSignature,
}

impl SignedPrekey {
    pub fn generate(identity: &IdentityKeyPair, id: u32) -> Result<Self, Error> {
        Self::from_secret(identity, id, &*random::<32>()?, &*random::<32>()?)
    }

    pub fn from_secret(
        identity: &IdentityKeyPair,
        id: u32,
        secret: &[u8; 32],
        sign_randomness: &[u8; 32],
    ) -> Result<Self, Error> {
        let public = x25519_public(secret);
        let signature = identity.sign_with_randomness(
            Context::SignedPrekey,
            &signed_prekey_data(id, &public),
            sign_randomness,
        )?;
        Ok(Self {
            id,
            secret: Zeroizing::new(*secret),
            public,
            signature,
        })
    }

    pub fn dh(&self, peer: &[u8; X25519_LEN]) -> Result<Secret32, Error> {
        x25519(&self.secret, peer)
    }
}

/// ML-KEM-768 signed last-resort prekey `PQSPK` (spec §2).
pub struct PqPrekey {
    pub id: u32,
    seed: Zeroizing<[u8; MLKEM768_SEED_LEN]>,
    pub public: Box<[u8; MLKEM768_EK_LEN]>,
    pub signature: HybridSignature,
}

impl PqPrekey {
    pub fn generate(identity: &IdentityKeyPair, id: u32) -> Result<Self, Error> {
        Self::from_seed(identity, id, &*random::<64>()?, &*random::<32>()?)
    }

    pub fn from_seed(
        identity: &IdentityKeyPair,
        id: u32,
        seed: &[u8; MLKEM768_SEED_LEN],
        sign_randomness: &[u8; 32],
    ) -> Result<Self, Error> {
        let public = mlkem768_public(seed);
        let signature = identity.sign_with_randomness(
            Context::PqPrekey,
            &pq_prekey_data(id, &public),
            sign_randomness,
        )?;
        Ok(Self {
            id,
            seed: Zeroizing::new(*seed),
            public,
            signature,
        })
    }

    pub fn decapsulate(&self, ct: &[u8; MLKEM768_CT_LEN]) -> Secret32 {
        mlkem768_decapsulate(&self.seed, ct)
    }
}

/// What a relay serves for a device (spec §3): identity and signed prekeys, all public.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrekeyBundle {
    pub identity: IdentityPublic,
    pub spk_id: u32,
    pub spk: [u8; X25519_LEN],
    pub spk_signature: HybridSignature,
    pub pqspk_id: u32,
    pub pqspk: Box<[u8; MLKEM768_EK_LEN]>,
    pub pqspk_signature: HybridSignature,
}

impl PrekeyBundle {
    pub fn new(identity: &IdentityKeyPair, spk: &SignedPrekey, pqspk: &PqPrekey) -> Self {
        Self {
            identity: identity.public().clone(),
            spk_id: spk.id,
            spk: spk.public,
            spk_signature: spk.signature.clone(),
            pqspk_id: pqspk.id,
            pqspk: pqspk.public.clone(),
            pqspk_signature: pqspk.signature.clone(),
        }
    }

    /// Verifies every signature (Ed25519 and ML-DSA-65) and the ML-KEM key check.
    /// Must succeed before any use of the bundle (spec §3). The caller additionally compares
    /// `identity.fingerprint()` with the verified one, when the contact is verified.
    pub fn verify(&self) -> Result<(), Error> {
        self.identity.verify_dh_signature()?;
        self.identity.verify(
            Context::SignedPrekey,
            &signed_prekey_data(self.spk_id, &self.spk),
            &self.spk_signature,
        )?;
        self.identity.verify(
            Context::PqPrekey,
            &pq_prekey_data(self.pqspk_id, &self.pqspk),
            &self.pqspk_signature,
        )?;
        mlkem768_check(&self.pqspk)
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
    use crate::primitives::mlkem768_encapsulate;

    fn to_hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn alice() -> IdentityKeyPair {
        IdentityKeyPair::from_seeds(&[1; 32], &[2; 32], &[3; 32], &[4; 32]).unwrap()
    }

    fn bob() -> IdentityKeyPair {
        IdentityKeyPair::from_seeds(&[11; 32], &[12; 32], &[13; 32], &[14; 32]).unwrap()
    }

    fn bundle(id: &IdentityKeyPair) -> PrekeyBundle {
        let spk = SignedPrekey::from_secret(id, 7, &[21; 32], &[22; 32]).unwrap();
        let pq = PqPrekey::from_seed(id, 8, &[23; 64], &[24; 32]).unwrap();
        PrekeyBundle::new(id, &spk, &pq)
    }

    #[test]
    fn labels_are_distinct_and_prefix_free() {
        let labels: Vec<&[u8]> = Context::ALL
            .iter()
            .map(|c| c.label())
            .chain([LABEL_FINGERPRINT])
            .collect();
        for (i, a) in labels.iter().enumerate() {
            assert!(a.starts_with(b"secure-com/") && a.ends_with(b"/v1"));
            for (j, b) in labels.iter().enumerate() {
                if i != j {
                    assert!(!b.starts_with(a), "{a:?} is a prefix of {b:?}");
                }
            }
        }
    }

    #[test]
    fn labels_match_spec() {
        let spec = include_str!("../../../docs/protocol.md");
        for c in Context::ALL {
            let label = core::str::from_utf8(c.label()).unwrap();
            assert!(
                spec.contains(&format!("\"{label}\"")),
                "{label} not in spec"
            );
        }
        assert!(spec.contains("\"secure-com/fp/v1\""));
    }

    #[test]
    fn identity_is_deterministic_and_self_signed() {
        let a = alice();
        assert_eq!(a.public(), alice().public());
        assert!(a.public().verify_dh_signature().is_ok());
        assert_eq!(a.public().ed25519, ed25519_public(&[1; 32]));
        assert_eq!(a.public().dh, x25519_public(&[3; 32]));
    }

    #[test]
    fn generated_identities_differ_and_verify() {
        let (a, b) = (
            IdentityKeyPair::generate().unwrap(),
            IdentityKeyPair::generate().unwrap(),
        );
        assert_ne!(a.public().fingerprint(), b.public().fingerprint());
        assert!(a.public().verify_dh_signature().is_ok());
    }

    #[test]
    fn signature_round_trip_in_every_context() {
        let a = alice();
        for c in Context::ALL {
            let sig = a.sign(c, b"data").unwrap();
            assert!(a.public().verify(c, b"data", &sig).is_ok());
        }
    }

    #[test]
    fn signature_is_bound_to_its_context() {
        let a = alice();
        for signed_in in Context::ALL {
            let sig = a.sign(signed_in, b"data").unwrap();
            for checked_in in Context::ALL {
                if checked_in != signed_in {
                    assert_eq!(
                        a.public().verify(checked_in, b"data", &sig),
                        Err(Error::BadSignature)
                    );
                }
            }
        }
    }

    #[test]
    fn both_halves_must_verify() {
        let (a, b) = (alice(), bob());
        let good = a.sign(Context::RelayAuth, b"m").unwrap();
        let other = a.sign(Context::RelayAuth, b"other").unwrap();
        let foreign = b.sign(Context::RelayAuth, b"m").unwrap();

        let mut bad_ed = good.clone();
        bad_ed.ed25519 = other.ed25519;
        let mut bad_mldsa = good.clone();
        bad_mldsa.mldsa65 = other.mldsa65.clone();
        let mut mixed = good.clone();
        mixed.mldsa65 = foreign.mldsa65.clone();

        for sig in [&bad_ed, &bad_mldsa, &mixed, &foreign] {
            assert_eq!(
                a.public().verify(Context::RelayAuth, b"m", sig),
                Err(Error::BadSignature)
            );
        }
        assert_eq!(
            a.public().verify(Context::RelayAuth, b"M", &good),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn identity_with_foreign_dh_key_is_rejected() {
        let mut forged = alice().public().clone();
        forged.dh = bob().public().dh;
        assert_eq!(forged.verify_dh_signature(), Err(Error::BadSignature));
    }

    #[test]
    fn valid_bundle_verifies() {
        assert!(bundle(&bob()).verify().is_ok());
    }

    #[test]
    fn tampered_bundles_are_rejected() {
        let good = bundle(&bob());
        let mut cases = Vec::new();

        let mut b = good.clone();
        b.spk[0] ^= 1;
        cases.push(("spk", b));
        let mut b = good.clone();
        b.spk_id += 1;
        cases.push(("spk_id", b));
        let mut b = good.clone();
        b.pqspk[0] ^= 1;
        cases.push(("pqspk", b));
        let mut b = good.clone();
        b.pqspk_id += 1;
        cases.push(("pqspk_id", b));
        // PQXDH key-confusion attack: swap the two prekey signatures.
        let mut b = good.clone();
        core::mem::swap(&mut b.spk_signature, &mut b.pqspk_signature);
        cases.push(("swapped signatures", b));
        // Prekeys signed by someone else.
        let mut b = good.clone();
        b.identity = alice().public().clone();
        cases.push(("foreign identity", b));

        for (name, b) in cases {
            assert!(b.verify().is_err(), "{name} accepted");
        }
    }

    #[test]
    fn correctly_signed_but_invalid_pq_prekey_is_rejected() {
        let id = bob();
        let mut b = bundle(&id);
        *b.pqspk = [0xff; MLKEM768_EK_LEN];
        b.pqspk_signature = id
            .sign(Context::PqPrekey, &pq_prekey_data(b.pqspk_id, &b.pqspk))
            .unwrap();
        assert_eq!(b.verify(), Err(Error::InvalidKey));
    }

    #[test]
    fn prekeys_agree_with_their_public_keys() {
        let id = bob();
        let spk = SignedPrekey::from_secret(&id, 1, &[31; 32], &[0; 32]).unwrap();
        let eph = [32u8; 32];
        assert_eq!(
            *spk.dh(&x25519_public(&eph)).unwrap(),
            *x25519(&eph, &spk.public).unwrap()
        );
        let pq = PqPrekey::from_seed(&id, 2, &[33; 64], &[0; 32]).unwrap();
        let (ct, ss) = mlkem768_encapsulate(&pq.public, &[34; 32]).unwrap();
        assert_eq!(*pq.decapsulate(&ct), *ss);
        assert_eq!(
            *id.dh(&x25519_public(&eph)).unwrap(),
            *x25519(&eph, &id.public().dh).unwrap()
        );
    }

    #[test]
    fn relay_auth_is_bound_to_server_name() {
        let a = alice();
        let data = relay_auth_data("relay.example", &[1; 32], &[2; 32]);
        assert_eq!(data.len(), 64 + 32 + 32);
        let sig = a.sign(Context::RelayAuth, &data).unwrap();
        let other = relay_auth_data("evil.example", &[1; 32], &[2; 32]);
        assert!(a.public().verify(Context::RelayAuth, &data, &sig).is_ok());
        assert_eq!(
            a.public().verify(Context::RelayAuth, &other, &sig),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn fingerprint_depends_on_every_key() {
        let base = alice().public().clone();
        let fp = base.fingerprint();
        let mut v = base.clone();
        v.ed25519[0] ^= 1;
        assert_ne!(v.fingerprint(), fp);
        let mut v = base.clone();
        v.mldsa65[0] ^= 1;
        assert_ne!(v.fingerprint(), fp);
        let mut v = base.clone();
        v.dh[0] ^= 1;
        assert_ne!(v.fingerprint(), fp);
        // The signature over IK_dh is not part of the identity.
        let mut v = base.clone();
        v.dh_signature.ed25519[0] ^= 1;
        assert_eq!(v.fingerprint(), fp);
    }

    /// Regression vector, frozen: detects any change of key derivation or fingerprint encoding.
    #[test]
    fn regression_fingerprint() {
        assert_eq!(to_hex(&alice().public().fingerprint()), REGRESSION_FP);
    }

    const REGRESSION_FP: &str = "d1af374b1e1dff604cdcc2900e1c561b6c49767ac15c2d496dba32527fd64e29e225ed885f7d2496426cb9972b150c8a732a8ed6c3eb82add6d5c9d5e3a23a1c";
}
