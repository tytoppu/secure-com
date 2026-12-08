# Dépendances

Toute dépendance est justifiée ici (CLAUDE.md) : rôle, maintenance, audit, taille.
`Cargo.lock` est commité ; cargo-audit et cargo-deny tournent en CI.

## Crate `protocol`

| Crate | Type | Rôle | Pourquoi celle-ci |
|---|---|---|---|
| `zeroize` 1.x | normale | Effacement des secrets en mémoire (exigé par CLAUDE.md) | Standard RustCrypto, sans dépendance, très utilisée ; `Zeroizing<T>` efface au drop |
| `hkdf` 0.13, `hmac` 0.13, `sha2` 0.11 | normale | HKDF-SHA-512, HMAC-SHA-512 (spec §1) | RustCrypto, maintenues, largement utilisées ; features `zeroize` activées pour effacer les états internes ; `sha2` sans features par défaut |
| `proptest` 1.x | dev uniquement | Tests de propriété (aller-retour, entrées arbitraires) | Référence en Rust, maintenue ; jamais compilée dans le binaire livré |

## Crate `protocol-fuzz` (hors workspace, nightly)

| Crate | Rôle | Pourquoi |
|---|---|---|
| `libfuzzer-sys` 0.4 | Pilote libFuzzer pour `cargo fuzz` | Outil standard du projet rust-fuzz ; jamais livré |
