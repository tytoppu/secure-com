# Dépendances

Toute dépendance est justifiée ici (CLAUDE.md) : rôle, maintenance, audit, taille.
`Cargo.lock` est commité ; cargo-audit et cargo-deny tournent en CI.

## Crate `protocol`

| Crate | Type | Rôle | Pourquoi celle-ci |
|---|---|---|---|
| `libcrux-ml-kem` 0.0.12 | normale | ML-KEM-768 (FIPS 203) | Cryspen ; implémentation portable **formellement vérifiée** (hax/F\*) : correction, sécurité mémoire, absence de panique. Variantes SIMD non activées (moins de code `unsafe`). API à aléa explicite, pratique pour les vecteurs de test. Version 0.0.x : API instable, à suivre. |
| `libcrux-ml-dsa` 0.0.12 | normale | ML-DSA-65 (FIPS 204) | Même projet, mêmes arguments ; garanties formelles moins complètes que pour ML-KEM à ce jour. |
| `x25519-dalek` 3 | normale | X25519 | dalek-cryptography, référence en Rust, auditée (Quarkslab 2019 sur curve25519-dalek) ; `zeroize` activé. |
| `ed25519-dalek` 3 | normale | Ed25519, vérification stricte | Idem ; `verify_strict` rejette clés d'ordre faible et `S` non canonique. |
| `hkdf` 0.13, `hmac` 0.13, `sha2` 0.11 | normale | HKDF-SHA-512, HMAC-SHA-512 (spec §1) | RustCrypto, maintenues, largement utilisées ; features `zeroize` activées pour effacer les états internes ; `sha2` sans features par défaut. |
| `zeroize` 1.x | normale | Effacement des secrets en mémoire (exigé par CLAUDE.md) | Standard RustCrypto, sans dépendance ; `Zeroizing<T>` efface au drop. |
| `getrandom` 0.4 | normale | Aléa du système (CSPRNG de l'OS) | Projet rust-random, base de l'écosystème ; appel direct à l'OS, pas de PRNG en espace utilisateur. |
| `ml-kem` 0.3, `ml-dsa` 0.1 | dev uniquement | Tests différentiels (même graine ⇒ mêmes octets que libcrux) | Implémentations RustCrypto **indépendantes** ; jamais livrées. Remplacent les vecteurs NIST que libcrux ne fournit pas dans son paquet. |
| `proptest` 1.x | dev uniquement | Tests de propriété | Référence en Rust ; jamais livrée. |

## Crate `protocol-fuzz` (hors workspace, nightly)

| Crate | Rôle | Pourquoi |
|---|---|---|
| `libfuzzer-sys` 0.4 | Pilote libFuzzer pour `cargo fuzz` | Outil standard du projet rust-fuzz ; jamais livré. |

## Avis ignorés (`.cargo/audit.toml`)

| Avis | Crate | Justification | À revoir |
|---|---|---|---|
| RUSTSEC-2026-0173 | `proc-macro-error2` (non maintenue) | Macro procédurale exécutée **à la compilation** seulement, via `hax-lib-macros` (annotations de vérification de libcrux) ; aucun code dans le binaire. « Non maintenue » ≠ vulnérabilité connue. | À chaque mise à jour de libcrux, et à l'étape (f). |

## Limites connues
- Les bibliothèques prennent certains secrets par valeur (`[u8; N]`) : des copies temporaires
  peuvent rester sur la pile. Les tampons possédés et les clés étendues sont effacés.
- cargo-deny signale des doublons de versions (`hax-lib`, `syn`) tirés par libcrux : aucun
  impact de sécurité, seulement sur le temps de compilation.
