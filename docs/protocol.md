# Protocol specification — v0.2 (DRAFT, unaudited)

Private Android messenger, ~10 users, untrusted store-and-forward relay.
Rule: no custom primitives. We only design and implement the *protocol* on top of audited primitives.

## Decisions log
- D1: No one-time prekeys (OPK / PQOPK). Handshake relies on signed prekeys only.
- D2: Post-quantum ratchet = one ML-KEM step per change of direction (no sparse ratchet in v1).
- D3: Header encryption is deferred to a later version; ratchet public keys are visible to the relay in v1 (known metadata leak).
- D4: Groups = admin-signed member list + pairwise fan-out over existing 1:1 sessions (§8). No group key, no MLS in v1.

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
3. If peer's latest `ek` is known: `(ct, ss) = Encaps(peer_ek)`; else `ss = 0`. The "else"
   branch happens exactly once per session: the initiator's first sending chain (§3), whose
   post-quantum secret already comes from `ss_pq` of the handshake.

**No KEM downgrade.** `ct` MUST be absent from messages of the initiator's first chain
(PREKEY messages, §5) and MUST be present in every other message. Any other combination is
rejected. Without this rule, an attacker holding a stolen ratchet state could send a step without
`ct`, skip the KEM and cancel post-quantum post-compromise security.
Initial state: the initiator has no `EKr` and sends its first `ek` in its PREKEY messages; the
responder therefore always has an `EKr` when it performs its first step.
4. `(RK, CKs) = KDF_RK(RK, dh_out || ss)`.
5. Header carries: new DH pub, new `ek`, `ct`.

**On receiving a new DH pub:** `dh_out = DH(own_dh_priv, header.dh)`; `ss = Decaps(matching dk, header.ct)`; `(RK, CKr) = KDF_RK(RK, dh_out || ss)`; store `header.ek` as `EKr`.

**Chain header consistency.** Every message of a sending chain carries the *same* triple
`(dh, ek, ct)` produced by the step that opened the chain, so that any message of the chain can
open it if earlier ones are lost or reordered.
- The receiver decapsulates `ct` only once, on the first message it sees for a new `dh`, and
  stores `(dh, ek, ct)` with the receiving chain (and with any chain kept for skipped keys).
- A later message with the same `dh` but a different `ek` or `ct` is rejected before any
  decryption.
- `dk` is generated together with the X25519 pair of the same step and erased with it.

Cost: ~2.3 KB (ek 1184 B + ct 1088 B) in **every message**, not only at a change of direction.
Accepted for a text messenger with ~10 users; a sparse PQ ratchet (D2) would remove it.
Skipped keys: `MAX_SKIP = 1000`, expire after 14 days.

## 5. Message format
`version(1) | header | ciphertext`
Header: `dh_pub(32) | ek(1184) | [ct(1088)] | pn | n` (`ek` and `ct` identical for the whole chain, §4).
Plaintext padded to multiples of 256 B. AEAD associated data = `AD || header`.

## 6. Relay server
- Stores sealed envelopes per recipient device ID; delivered over WebSocket + TLS 1.3; deleted after ack; TTL 30 days.
- Prekey bundle endpoints. Device authentication by signed challenge (no passwords on the server).
- No content logs; minimal metadata.

## 7. Local storage (summary, detailed in v0.3)
- Ratchet state: encrypted by an Android Keystore key (StrongBox if available), so reception works while locked.
- Per conversation: local hybrid keypair; received plaintext is re-encrypted to its public key and cleared from memory. Private key wrapped with Argon2id(password) combined with a Keystore key.

## 8. Groups
Groups reuse the 1:1 sessions of §3–4: there is no group key. The relay only sees N ordinary
1:1 envelopes and does not know a group exists.

**Membership list** (`GroupState`), canonically encoded:
```
group_id(32, random) | epoch(u64) | admins[] | members[] (each = fingerprint of §2)
sig = Ed25519 + ML-DSA-65 signature by one admin's IK_sig over
      "group-state-v1" || canonical(GroupState)      (both must verify)
```
- Created by its first admin with `epoch = 0`. Any change (add/remove member, add/remove
  admin) produces a new `GroupState` with `epoch + 1`, signed by an admin listed in the
  *previous* state.
- Distributed only inside 1:1 ratchet messages, never in clear to the relay.
- A receiver accepts a new state only if: signature valid, signer is an admin of the state it
  currently holds, and `epoch` is exactly `current + 1`. Older or equal epochs are rejected
  (prevents rollback, e.g. re-adding a removed member).
- On first invitation, a member trusts the state it receives (same trust as a 1:1 first contact);
  fingerprints in the list are compared with verified contacts when they exist.

**Sending:** the plaintext payload is `group_id | epoch | H(GroupState) | body`, then encrypted
individually to each current member through its 1:1 session (pairwise fan-out). Receivers drop
messages whose `group_id` is unknown, whose sender is not a member of that epoch, or whose
`H(GroupState)` differs from theirs (divergent views are surfaced to the user).

**Properties and limits:**
- Sender authentication comes from the 1:1 session: a member cannot forge another member's message.
- No transcript consistency: a malicious member can send different contents to different members.
- A malicious admin can sign two different states with the same epoch (equivocation). Detected
  when members compare `H(GroupState)`, not prevented.
- A removed member keeps everything received before removal; it stops receiving because nobody
  encrypts to it any more (relies on honest clients).
- Cost is linear in group size; fine for ~10 users.

## 9. Open questions
- Formal verification (Tamarin / ProVerif)
- Exact QR content (fingerprint only, keys fetched from relay and checked against it)
- Header encryption (D3, later)
- Sparse PQ ratchet (D2, possible future upgrade)
