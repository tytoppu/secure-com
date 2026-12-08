# Threat model — v0.3 (DRAFT)

Companion to [protocol.md](protocol.md) v0.3. Section numbers (§) refer to the spec.
This is a personal, **unaudited** project for ~10 people. It is not more secure than Signal:
Signal has years of audits, formal analyses, one-time prekeys, sealed sender and a large
anonymity set; this project has none of these.

## 1. Assets
- Message contents (1:1 and groups), attachments if added later.
- Long-term identity keys (`IK_sig`, `IK_dh`), prekeys, ratchet state, conversation keys.
- Social graph and timing (who talks to whom, when, how much): protected only partially.

## 2. Adversaries

| # | Adversary | Capabilities |
|---|---|---|
| A1 | Network | Observes, blocks, modifies, replays traffic between clients and relay. |
| A2 | Compromised relay | Full control of the server: storage, code, TLS key, prekey distribution. |
| A3 | Future quantum, passive | Records traffic today, decrypts later ("harvest now, decrypt later"). |
| A4 | Quantum, active | Can compute discrete logarithms during a live session. |
| A5 | Phone thief | Holds a locked phone; may have forensic tools, may root it. |
| A6 | Malicious contact / group member / group admin | Legitimate participant acting dishonestly. |

## 3. What is covered

| Threat | Covered by | Adversaries |
|---|---|---|
| Reading message contents in transit or on the relay | E2E encryption, AEAD (§4, §5) | A1, A2 |
| Decrypting recorded traffic with a future quantum computer | ML-KEM-768 in handshake (§3) and in every ratchet step (§4) | A3 |
| Reading past messages after a key compromise | Forward secrecy: chain and message keys erased after use (§4) | A1–A3 |
| Reading future messages after a one-time state compromise | Post-compromise security, classical **and** PQ: new DH + KEM each step (§4); KEM downgrade rejected (§4) | A1–A3 |
| Substituting the responder's prekeys | Ed25519 + ML-DSA-65 signatures over prekeys (§2, §6) | A2, A4 |
| Substituting a contact's identity key | Safety number / QR compared in person (§2) | A2 |
| Modifying, reordering, replaying messages | AEAD over header + version + type (§5); erased message keys; seen-`EK_A` set for PREKEY (§3, §5) | A1, A2 |
| KEM re-encapsulation, DH/KEM key confusion | Transcript and step keys bound in KDF/AD, disjoint key encodings (§2–4) | A2 |
| Cross-context signature reuse | Labelled signature contexts (§6) | A2 |
| Rolling back a group to an older member list | Strict `epoch + 1` rule, admin signatures (§8) | A2, A6 |
| Reading conversations on a locked, stolen phone | Keystore-protected storage; per-conversation password + Argon2id; history re-encrypted to the conversation X-Wing key (§7) | A5 |

## 4. Accepted limits (by design)

### L1 — Initiator authentication is classical only (spec §0, decision D5)
The initiator is authenticated only implicitly by `DH1 = DH(IK_dh_A, SPK_B)`. An **active**
quantum adversary (A4) who computes `IK_dh_A`'s private key can open sessions *as Alice* with
Bob. The responder side is protected (ML-DSA-signed prekeys), and passive recording (A3) is
not affected: confidentiality still relies on ML-KEM.
- **Why accepted:** signing the transcript with ML-DSA would fix it but would make every
  session start a non-repudiable proof that Alice talked to Bob (loss of deniability). Today no
  active quantum adversary exists; A3 is the realistic quantum threat. Same trade-off as Signal's
  PQXDH.
- **Mitigation:** identity verification in person still detects a substituted *identity*; it
  does not detect impersonation by someone who broke Alice's X25519 key.

### L2 — No forward secrecy for initial messages until prekeys are erased (spec D1, §2)
Without one-time prekeys, the PREKEY messages are protected by `SPK_B`/`PQSPK_B`, which live up
to 28 days (7 days in use + 21 days retention). During that window:
- a classical attacker who steals `IK_dh_B`, `SPK_B` **and** `PQSPK_B` private keys from Bob's
  phone can decrypt recorded PREKEY messages sent to those prekeys;
- a quantum attacker (A3) who has the recordings needs only `PQSPK_B`'s private key (the DH
  parts fall to the quantum computer).

Later messages are unaffected (ratchet). Replay of a PREKEY message is blocked by the seen-`EK_A`
set kept as long as the prekeys (§3).
- **Why accepted:** one-time prekeys need a server-side pool, refill logic and exhaustion
  handling; for ~10 users the window above was judged acceptable. Revisit if usage grows.

### L3 — Background reception exposes future messages on a compromised phone
To receive while locked, the ratchet state is protected by a Keystore key only, not by the
conversation password (§7). An attacker who roots an **unlocked** or vulnerable phone and
extracts the state can decrypt messages received *after* the theft until the next ratchet step
by the honest peer re-establishes secrecy. The conversation password protects the stored
history only.

### L4 — Metadata
The relay (A2) sees device IDs, IP addresses, timing, message sizes (to 256 B), and in v1 the
ratchet public keys in clear (D3), which link messages of the same session. No sealed sender,
no cover traffic. With ~10 users, timing alone reveals a lot.

### L5 — Trust on first use
There is no key transparency. Until a safety number is compared in person, a compromised relay
can substitute a contact's identity at first contact. Unverified contacts must be shown as such.

### L6 — Groups (§8)
No transcript consistency (a member can send different contents to different members); admin
equivocation is detected, not prevented; removed members keep past messages; removal relies on
honest clients no longer encrypting to them.

## 5. Not covered (out of scope)
- A compromised **unlocked** device, malware, a malicious keyboard or accessibility service.
- Plaintext in the Kotlin UI: JVM strings cannot be reliably zeroized; FLAG_SECURE blocks
  screenshots, not a compromised OS.
- Android Keystore / StrongBox implementation bugs; devices without StrongBox fall back to TEE.
- Weak conversation passwords if the Keystore key is also extracted (Argon2id only slows
  brute force).
- Availability: the relay can drop or delay messages; a missing message is noticed only through
  ratchet counters (`n`, `pn`), not prevented.
- Side channels in the underlying libraries; physical attacks on the device while in use.
- Leaked invitation codes: an outsider could register and send messages, but cannot read
  anyone's traffic.
- X-Wing is still an Internet-Draft (pinned to draft-11); a change before the RFC needs a
  migration.
- No external audit; no formal verification yet (spec §9).

## 6. Per-component sections
Filled when each component is "done" (CLAUDE.md): what it protects, what it assumes, known
weaknesses, tests and fuzzing performed.

| Component | Status |
|---|---|
| Wire format parser (§5) | not implemented |
| Handshake (§3) | not implemented |
| Double Ratchet + KEM step (§4) | not implemented |
| Safety number (§2) | not implemented |
| Sealed box (§7) | not implemented |
| Groups (§8) | not implemented |
| Relay (§6) | not implemented |
