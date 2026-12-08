# (b) Crate `protocol` — en cours

Crate pur (aucune entrée/sortie), `#![forbid(unsafe_code)]`. Un module par composant ; chaque
module cite la section de la spec qu'il implémente.

| Module | Spec | Tests exigés | État |
|---|---|---|---|
| `encoding` (types de clés, `enc()`) | §2 | aller-retour, rejet type/longueur | fait |
| `wire` (format des messages, parseur) | §5 | octets connus, aller-retour, chaque règle de rejet, propriétés (pas de panique, encodage canonique), fuzzing | fait (fuzzing : voir Outillage) |
| `padding` (ISO/IEC 7816-4) | §5 | aller-retour toutes tailles, rejets | fait |
| `kdf` (HKDF/HMAC, `KDF_RK`, `KDF_CK`, clé de message) | §1 | vecteurs RFC 4231, conformité HKDF = RFC 5869, séparation des labels | fait (+ vecteurs de régression figés) |
| `keys` (identité, prekeys, signatures à contexte) | §2, §6 | vecteurs primitives, rejet signature hors contexte | fait (+ tests différentiels, bundle falsifié, empreinte figée) |
| `handshake` (X3DH hybride) | §3 | aller-retour Alice/Bob, rejet rejeu `EK_A`, liaison transcription | à faire |
| `ratchet` (Double Ratchet + KEM) | §4 | aller-retour, perdus, désordonnés, rejoués, incohérence `(dh, ek, ct)`, refus downgrade | à faire |
| `safety` (safety number, QR) | §2 | symétrie A/B, vecteurs figés | à faire |
| `sealed` (boîte scellée X-Wing) | §7 | vecteurs draft-11, aller-retour, déplacement de boîte refusé | à faire |
| `group` (GroupState) | §8 | epoch, rollback, signataire non admin | à faire |

## Outillage
- [x] Workspace Cargo, toolchain figée, `Cargo.lock` commité
- [x] CI : fmt, clippy `-D warnings`, tests, cargo-audit, cargo-deny, fuzzing court du parseur (2 min, Linux ; non lancé en local sous Windows)
- [x] Dépendances ML-KEM, ML-DSA, X25519, Ed25519 choisies et justifiées (docs/dependencies.md) ; X-Wing à choisir avant `sealed`
- [x] Module `primitives` : enveloppes des bibliothèques appliquant les règles §1 (vecteurs RFC 7748 / RFC 8032, tests différentiels ML-KEM et ML-DSA contre RustCrypto)

## Si la spec change
| Section modifiée | Revoir |
|---|---|
| §1 KDF | `kdf` + tous les vecteurs figés en aval |
| §2 clés / encodage | `encoding`, `keys`, `safety` |
| §3 handshake | `handshake`, `wire` (PREKEY) |
| §4 ratchet | `ratchet` |
| §5 format | `wire`, `padding`, corpus de fuzzing |
| §7 boîte scellée | `sealed` |
| §8 groupes | `group` |
