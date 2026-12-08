# Protocol specification — v0.2 (DRAFT, unaudited)

Private Android messenger, ~10 users, untrusted store-and-forward relay.
Rule: no custom primitives. We only design and implement the *protocol* on top of audited primitives.

## Decisions log
- D1: No one-time prekeys (OPK / PQOPK). Handshake relies on signed prekeys only.
- D2: Post-quantum ratchet = one ML-KEM step per change of direction (no sparse ratchet in v1).
- D3: Header encryption is deferred to a later version; ratchet public keys are visible to the relay in v1 (known metadata leak).

## 0. Goals / non-goals
**Goals:** end-to-end encryption, forward secrecy, post-compromise security (classical AND post-quantum), resistance to harvest-now-decrypt-later, mutual authentication, offline delivery through an untrusted relay.
**Non-goals:** full metadata hiding, anonymity, calls, multi-device, protection against a compromised *unlocked* device.

## 1. Primitives
| Role | Choice |
|---|---|
| KEM | ML-KEM-768 (FIPS 203) |
| DH | X25519 |
| Signatures | Ed25519 + ML-DSA-65 (FIPS 204), both must verify |
| AEAD | XChaCha20-Poly1305 (key + nonce derived from the message key via HKDF) |
| KDF | HKDF-SHA-512 |
| Password KDF | Argon2id |

## 2. Keys (per device)
- `IK_sig`: Ed25519 + ML-DSA-65 identity signing keys
- `IK_dh`: X25519 identity DH key, signed by `IK_sig`
- `SPK`: X25519 signed prekey (rotated every 7–30 days)
- `PQSPK`: ML-KEM-768 signed last-resort prekey (same rotation)
- Fingerprint = SHA-512(canonical encoding of `IK_sig` and `IK_dh` public keys), shown as a safety number / QR code and compared in person.

## 3. Initial handshake (PQXDH-style, no one-time prekeys)
Alice fetches Bob's bundle (verifies all signatures, checks fingerprint against the one verified in person), then:
```
DH1 = DH(IK_dh_A, SPK_B)
DH2 = DH(EK_A,    IK_dh_B)
DH3 = DH(EK_A,    SPK_B)
(ct, ss_pq) = Encaps(PQSPK_B)
SK  = HKDF(0xFF*32 || DH1 || DH2 || DH3 || ss_pq, info = "proto-v1")
AD  = enc(IK_A) || enc(IK_B)
```
`SK` becomes the initial root key `RK`. Bob uses `SPK_B` as his first ratchet key.
Note: without one-time prekeys, an initial message can be replayed to the same prekey until it rotates; the receiver must reject duplicate handshake messages (track seen `EK_A` per prekey epoch).

## 4. Ratchet (Signal Double Ratchet + KEM step)
State: `RK, DHs, DHr, KEMs(dk,ek), EKr, CKs, CKr, Ns, Nr, PN, MKSKIPPED`.

**Symmetric ratchet (inside a chain):** `MK = KDF(CK, 0x01)`, `CK' = KDF(CK, 0x02)`. Old `CK` and used `MK` are erased → forward secrecy.

**Hybrid ratchet step (each time a party starts a new sending chain):**
1. Generate a new X25519 pair and a new ML-KEM-768 pair `(dk, ek)`.
2. `dh_out = DH(new_dh_priv, peer_dh_pub)`.
3. If peer's latest `ek` is known: `(ct, ss) = Encaps(peer_ek)`; else `ss = 0`.
4. `(RK, CKs) = KDF_RK(RK, dh_out || ss)`.
5. Header carries: new DH pub, new `ek`, `ct`.

**On receiving a new DH pub:** `dh_out = DH(own_dh_priv, header.dh)`; `ss = Decaps(matching dk, header.ct)`; `(RK, CKr) = KDF_RK(RK, dh_out || ss)`; store `header.ek` as `EKr`.

Cost: ~2.3 KB (ek 1184 B + ct 1088 B) per change of direction. Acceptable for text.
Skipped keys: `MAX_SKIP = 1000`, expire after 14 days.

## 5. Message format
`version(1) | header | ciphertext`
Header: `dh_pub(32) | [ek(1184)] | [ct(1088)] | pn | n`.
Plaintext padded to multiples of 256 B. AEAD associated data = `AD || header`.

## 6. Relay server
- Stores sealed envelopes per recipient device ID; delivered over WebSocket + TLS 1.3; deleted after ack; TTL 30 days.
- Prekey bundle endpoints. Device authentication by signed challenge (no passwords on the server).
- No content logs; minimal metadata.

## 7. Local storage (summary, detailed in v0.3)
- Ratchet state: encrypted by an Android Keystore key (StrongBox if available), so reception works while locked.
- Per conversation: local hybrid keypair; received plaintext is re-encrypted to its public key and cleared from memory. Private key wrapped with Argon2id(password) combined with a Keystore key.

## 8. Open questions
- Groups: pairwise fan-out (default)
- Formal verification (Tamarin / ProVerif)
- Exact QR content (fingerprint only, keys fetched from relay and checked against it)
- Header encryption (D3, later)
- Sparse PQ ratchet (D2, possible future upgrade)
