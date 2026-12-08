# Dépendances

Toute dépendance est justifiée ici (CLAUDE.md) : rôle, maintenance, audit, taille.
`Cargo.lock` est commité ; cargo-audit et cargo-deny tournent en CI.

## Crate `protocol`

| Crate | Type | Rôle | Pourquoi celle-ci |
|---|---|---|---|
| `proptest` 1.x | dev uniquement | Tests de propriété (aller-retour, entrées arbitraires) | Référence en Rust, maintenue ; jamais compilée dans le binaire livré |
