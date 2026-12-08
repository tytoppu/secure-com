# Protocol specification — v0.3.1 (DRAFT, unaudited)

Private Android messenger, ~10 users, untrusted store-and-forward relay.
Rule: no custom primitives. We only design and implement the *protocol* on top of audited primitives.

## Decisions log
- D1: No one-time prekeys (OPK / PQOPK). Handshake relies on signed prekeys only.
- D2: Post-quantum ratchet = one ML-KEM step per change of direction (no sparse ratchet in v1).
- D3: Header encryption is deferred to a later version; ratchet public keys are visible to the relay in v1 (known metadata leak).
- D4: Groups = admin-signed member list + pairwise fan-out over existing 1:1 sessions (§8). No group key, no MLS in v1.
- D5: No transcript signature by the initiator: deniability over post-quantum initiator authentication (§0).

## Changes v0.3 → v0.3.1
Primitive usage rules (§1): non-contributory X25519 rejected, strict Ed25519, hedged ML-DSA,
ML-KEM `ek` check, seed storage, injectable randomness for tests.

## Changes v0.2 → v0.3
Groups (§8); `(dh, ek, ct)` repeated per chain and checked (§4); no KEM downgrade (§4);
transcript, prekey ids and step keys bound into KDF/AD, disjoint key encodings (§2–4);
byte-exact wire format (§5); normative KDFs (§1); precise authentication claim (§0);
aligned lifetimes (§2, §4, §6); signature domain separation and relay challenge (§6);
safety number and QR (§2); X-Wing sealed box (§7).

## 0. Goals / non-goals
**Goals:** end-to-end encryption, forward secrecy, post-compromise security (classical AND post-quantum), resistance to harvest-now-decrypt-later, mutual authentication against classical adversaries, deniability of the handshake, offline delivery through an untrusted relay.

**Authentication, precisely.** The responder's prekeys are signed with Ed25519 *and* ML-DSA-65,
so a quantum adversary cannot substitute them: only the real responder can decapsulate `ss_pq`.
The initiator is authenticated only implicitly, through `DH1` (X25519): an *active* adversary
able to compute discrete logarithms could impersonate the initiator. This is deliberate: signing
the transcript would fix it but would also make the handshake non-deniable. Same limit as
Signal's PQXDH; see docs/threat-model.md.
**Non-goals:** full metadata hiding, anonymity, calls, multi-device, protection against a compromised *unlocked* device.

## 1. Primitives
| Role | Choice |
|---|---|
| KEM | ML-KEM-768 (FIPS 203) |
| DH | X25519 |
| Signatures | Ed25519 + ML-DSA-65 (FIPS 204), both must verify |
| AEAD | XChaCha20-Poly1305 (key + nonce derived from the message key via HKDF) |
| KDF | HKDF-SHA-512 (RFC 5869), HMAC-SHA-512 for the chain KDF |
| Hash | SHA-512 |
| Hybrid KEM (local sealed box only, §7) | X-Wing (X25519 + ML-KEM-768), draft-11 |
| Password KDF | Argon2id |

### Key derivations (normative)
Labels are ASCII without terminator. Every `info` is `label || fixed-size hash`, so it cannot be
ambiguous. `Z(n)` = n zero bytes.
| Name | Definition | Output |
|---|---|---|
| Handshake | `HKDF(salt = Z(64), ikm = 0xFF*32 \|\| DH1 \|\| DH2 \|\| DH3 \|\| ss_pq, info = "secure-com/x3dh/v1" \|\| TH, L = 32)` | `SK` = first `RK` |
| `KDF_RK(RK, ikm, HH)` | `HKDF(salt = RK, ikm, info = "secure-com/rk/v1" \|\| HH, L = 64)` | new `RK` (32) \|\| `CK` (32) |
| `KDF_CK(CK)` | `MK = HMAC-SHA-512(CK, 0x01)[0..32]`, `CK' = HMAC-SHA-512(CK, 0x02)[0..32]` | `MK`, `CK'` |
| Message key | `HKDF(salt = Z(64), ikm = MK, info = "secure-com/msg/v1", L = 56)` | key (32) \|\| nonce (24) |

- `ss` absent (§4 step 3) = `Z(32)`, so `ikm` always has length 64 and the formula never changes
  when the KEM is plugged in.
- Each `MK` encrypts exactly one message, so a nonce derived from it is never reused.

### Primitive usage rules (normative)
- **X25519**: a DH output equal to the identity (all zeros, low-order peer key) is rejected.
  Otherwise a malicious peer could force a known shared secret.
- **Ed25519**: verification uses strict mode (RFC 8032 checks, no small-order keys, canonical
  `S`), so a signature has exactly one valid encoding.
- **ML-DSA-65**: hedged signing (FIPS 204, 32 fresh random bytes), empty FIPS 204 context;
  domain separation comes from our labels (§6).
- **ML-KEM-768**: every received `ek` (prekey bundle, ratchet header) passes the FIPS 203
  §7.2 encapsulation key check (modulus check) before use; a failing key is rejected.
- **Private keys are stored as seeds** (Ed25519 32 B, ML-DSA-65 ξ 32 B, ML-KEM-768 `d || z`
  64 B, X25519 32 B) in zeroizing memory; expanded keys are recomputed when needed and erased.
- **Randomness** comes from the OS CSPRNG. Every function that consumes randomness also has a
  variant taking it explicitly, used only by tests and test vectors.

## 2. Keys (per device)
- `IK_sig`: Ed25519 + ML-DSA-65 identity signing keys
- `IK_dh`: X25519 identity DH key, signed by `IK_sig`
- `SPK`: X25519 signed prekey, rotated every 7 days
- `PQSPK`: ML-KEM-768 signed last-resort prekey, rotated with `SPK`
- After rotation, the old `SPK`/`PQSPK` private keys (and the seen-`EK_A` set of §3) are kept
  21 days, then erased. Why 21 = 7 + 14: a sender may fetch the bundle just before rotation and
  its PREKEY message may then wait up to the relay TTL (14 days, §6); 7 days of margin cover
  a bundle cached by the sender. Senders refetch a bundle older than 7 days.
- Fingerprint `FP = SHA-512("secure-com/fp/v1" || enc(IK_sig.ed25519) || enc(IK_sig.mldsa65) || enc(IK_dh))`.
- Safety number of a pair (identical on both phones):
  `S = SHA-512("secure-com/safety/v1" || min(FP_A, FP_B) || max(FP_A, FP_B))`, with min/max
  in lexicographic byte order, so both sides compute the same value without knowing who is
  "first". Displayed as 60 digits: 12 groups, group `i` = `u40(S[5i..5i+5]) mod 100000`
  (≈ 199 bits). QR code = `0x01 (version) || S` (65 bytes); the scanner recomputes `S` from
  the keys it holds and compares in constant time. Compared in person.
- Prekey identifiers: `spk_id`, `pqspk_id` (u32, chosen by the owner, never reused).

**Public key encoding `enc()`.** Every public key is encoded as `type(1) || raw bytes`, with
pairwise disjoint types: `0x01` X25519, `0x02` ML-KEM-768 `ek`, `0x03` Ed25519, `0x04` ML-DSA-65.
A key whose type byte or length does not match where it is used is rejected. This is the
"pairwise disjoint encodings" requirement of PQXDH rev. 2 (Bhargavan et al., USENIX Sec. 2024,
§4.1.1): without it, swapping the SPK and PQSPK signatures makes Alice use a DH key as a KEM
key and vice versa, which voids the security proofs.

## 3. Initial handshake (PQXDH-style, no one-time prekeys)
Alice fetches Bob's bundle (verifies all signatures, checks fingerprint against the one verified in person), then:
```
DH1 = DH(IK_dh_A, SPK_B)
DH2 = DH(EK_A,    IK_dh_B)
DH3 = DH(EK_A,    SPK_B)
(ct, ss_pq) = Encaps(PQSPK_B)
TR  = enc(IK_sig_A) || enc(IK_dh_A) || enc(IK_sig_B) || enc(IK_dh_B)
   || spk_id || enc(SPK_B) || pqspk_id || enc(PQSPK_B) || enc(EK_A) || ct
TH  = SHA-512(TR)
SK  = HKDF(0xFF*32 || DH1 || DH2 || DH3 || ss_pq, info = "secure-com/x3dh/v1" || TH)   (§1)
AD  = TH
```
(`enc(IK_sig_X)` = Ed25519 key then ML-DSA-65 key, both with `enc()`.)

**Why bind the transcript.** PQXDH rev. 1 was vulnerable to a *KEM re-encapsulation attack*
(Bhargavan et al., §4.1.2): IND-CCA alone does not prevent an attacker who knows one key pair from
producing, for another public key, a ciphertext that decapsulates to the same secret; the two
parties then disagree on which PQSPK was used. Their fix (rev. 2) is to put the PQSPK in the AD,
and they recommend for a rev. 3 to put *all* public keys in the KDF input "to avoid relying on"
an extra KEM binding property (§5.2, §6.1: KEM public key and ciphertext "should be mutually
authenticated"). We do both. We cannot rely on ML-KEM itself: Schmieg (ePrint 2024/523) shows
ML-KEM is neither MAL-BIND-K-PK nor MAL-BIND-K-CT. Prekey identifiers are included too, so both
sides agree on exactly which prekeys were consumed.
`SK` becomes the initial root key `RK`. Bob uses `SPK_B` as his first ratchet key.
Note: without one-time prekeys, an initial message can be replayed to the same prekey until it rotates; the receiver must reject duplicate handshake messages (track seen `EK_A` per prekey epoch).

## 4. Ratchet (Signal Double Ratchet + KEM step)
State: `RK, DHs, DHr, KEMs(dk,ek), EKr, CKs, CKr, Ns, Nr, PN, MKSKIPPED`.

**Symmetric ratchet (inside a chain):** `(MK, CK') = KDF_CK(CK)` (§1). Old `CK` and used `MK` are erased → forward secrecy.

**Hybrid ratchet step (each time a party starts a new sending chain):**
1. Generate a new X25519 pair and a new ML-KEM-768 pair `(dk, ek)`.
2. `dh_out = DH(new_dh_priv, peer_dh_pub)`.
3. If peer's latest `ek` is known: `(ct, ss) = Encaps(peer_ek)`; else `ss = Z(32)`. The "else"
   branch happens exactly once per session: the initiator's first sending chain (§3), whose
   post-quantum secret already comes from `ss_pq` of the handshake.

**No KEM downgrade.** `ct` MUST be absent from messages of the initiator's first chain
(PREKEY messages, §5) and MUST be present in every other message. Any other combination is
rejected. Without this rule, an attacker holding a stolen ratchet state could send a step without
`ct`, skip the KEM and cancel post-quantum post-compromise security.
Initial state: the initiator has no `EKr` and sends its first `ek` in its PREKEY messages; the
responder therefore always has an `EKr` when it performs its first step.
4. `(RK, CKs) = KDF_RK(RK, dh_out || ss, HH)` with
   `HH = SHA-512(enc(new_dh_pub) || enc(peer_dh_pub) || enc(new_ek) || enc(peer_ek) || ct)`
   (`peer_ek` and `ct` are empty when absent, §4 step 3). Same reason as §3: every public key
   and the KEM ciphertext of the step enter the KDF, so both sides agree on them.
5. Header carries: new DH pub, new `ek`, `ct`.

**On receiving a new DH pub:** `dh_out = DH(own_dh_priv, header.dh)`; `ss = Decaps(matching dk, header.ct)`; `(RK, CKr) = KDF_RK(RK, dh_out || ss, HH)` (same `HH`, keys seen from the sender's side); store `header.ek` as `EKr`.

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
Skipped keys: `MAX_SKIP = 1000`, erased 14 days after being stored. This must stay ≥ the relay
TTL (§6): a skipped key is created when a *later* message arrives, so the missing message was
already sent and can wait at most one TTL more.

## 5. Message format
All integers are unsigned big-endian. All fields have a fixed size except the final AEAD
ciphertext, so the parser never reads a length from the attacker.
```
message      = version(1) = 0x01 | type(1) | body
type 0x01    PREKEY  : body = prekey_hdr | ratchet_hdr_noct | aead_ct
type 0x02    NORMAL  : body = ratchet_hdr | aead_ct

prekey_hdr       = enc(IK_sig_A.ed25519)(33) | enc(IK_sig_A.mldsa65)(1953) | enc(IK_dh_A)(33)
                 | spk_id(4) | pqspk_id(4) | enc(EK_A)(33) | ct_pq(1088)
ratchet_hdr_noct = enc(dh_pub)(33) | enc(ek)(1185) | pn(4) | n(4)
ratchet_hdr      = enc(dh_pub)(33) | enc(ek)(1185) | ct(1088) | pn(4) | n(4)
aead_ct          = XChaCha20-Poly1305 output, everything up to the end (>= 256 + 16 bytes)
```
- PREKEY is sent by the initiator until it receives a first reply; it is the only type without
  `ct` (§4, no KEM downgrade). Bob's identity is not repeated: it is fixed by the session.
- **AEAD associated data** = `TH || all message bytes before aead_ct` (version and type
  included), so any change of version, type or header makes decryption fail.
- **Padding**: ISO/IEC 7816-4 (append `0x80`, then `0x00` up to a multiple of 256 B) before
  encryption. Hides the exact length, not the order of magnitude.
- **Parser rules**: reject unknown version or type, wrong key type bytes (§2), a message
  shorter than its fixed part, `aead_ct` shorter than 272 B or with `(len - 16) % 256 != 0`,
  and any message larger than 64 KiB. Parsing never touches secret state; it is the fuzzing
  target.
- Replay: a PREKEY message whose `EK_A` was already seen for that `(spk_id, pqspk_id)` is
  rejected (§3); NORMAL replays fail because the message key was erased after first use.

## 6. Relay server
- Stores sealed envelopes per recipient device ID; delivered over WebSocket + TLS 1.3; deleted after ack; TTL 14 days (§2 and §4 lifetimes depend on it).
- Prekey bundle endpoints. Device authentication by signed challenge (no passwords on the server):
  1. the relay sends `nonce` (32 random bytes, single use, valid 60 s);
  2. the client signs with `IK_sig` (Ed25519 + ML-DSA-65, both verified)
     `"secure-com/relay-auth/v1" || SHA-512(server_name) || device_id(32) || nonce`,
     where `server_name` is the host name the client *expects* (from its config, not from the
     server);
  3. the relay checks both signatures against the registered identity, then burns the nonce.

  Why the label and the server name: the same `IK_sig` also signs prekeys and group states;
  without a label a malicious relay could make the client sign bytes that are meaningful
  elsewhere, and without the expected name a fake relay could forward a real relay's challenge.

**Signature contexts.** Every signature made with `IK_sig` covers `label || data` with a
distinct label: `"secure-com/ik-dh/v1"` (`IK_dh`), `"secure-com/spk/v1"` (`spk_id || enc(SPK)`),
`"secure-com/pqspk/v1"` (`pqspk_id || enc(PQSPK)`), `"secure-com/relay-auth/v1"` (above),
`"secure-com/group-state/v1"` (§8). A signature valid in one context is never valid in another.
- No content logs; minimal metadata.

## 7. Local storage (summary; Argon2id parameters and on-disk format in a later version)
- Ratchet state: encrypted by an Android Keystore key (StrongBox if available), so reception works while locked.
- Per conversation: local hybrid keypair; received plaintext is re-encrypted to its public key and cleared from memory. Private key wrapped with Argon2id(password) combined with a Keystore key.

**Sealed box (re-encryption to the conversation key).** The conversation keypair is an
**X-Wing** keypair (X25519 + ML-KEM-768, draft-connolly-cfrg-xwing-kem-11: 32-byte private
seed, 1216-byte public key). We do not write our own hybrid combiner: X-Wing's is specified,
analysed, and binding (MAL-BIND-K-PK / K-CT per §6.1 of the draft), unlike plain ML-KEM.
```
Seal(pk, conv_id, msg_id, plaintext):
  (ct_kem, ss) = XWing.Encaps(pk)                                   # ct_kem: 1120 B
  key || nonce = HKDF(salt = Z(64), ikm = ss, info = "secure-com/seal/v1", L = 56)
  box          = ct_kem || XChaCha20-Poly1305(key, nonce, padded(plaintext),
                           ad = "secure-com/seal/v1" || conv_id(32) || msg_id(16) || ct_kem)
Open(sk, conv_id, msg_id, box): split, XWing.Decaps, same derivation, AEAD decrypt.
```
A fresh encapsulation per box means each key/nonce is used once. `conv_id`/`msg_id` in the AD
prevent moving a box to another conversation or message slot. Caveat: X-Wing is still an
Internet-Draft; we pin draft-11 and its test vectors, and must follow changes before an RFC.

## 8. Groups
Groups reuse the 1:1 sessions of §3–4: there is no group key. The relay only sees N ordinary
1:1 envelopes and does not know a group exists.

**Membership list** (`GroupState`), canonically encoded:
```
group_id(32, random) | epoch(u64) | admins[] | members[] (each = fingerprint of §2)
sig = Ed25519 + ML-DSA-65 signature by one admin's IK_sig over
      "secure-com/group-state/v1" || canonical(GroupState)      (both must verify)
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
- Header encryption (D3, later)
- Sparse PQ ratchet (D2, possible future upgrade)
