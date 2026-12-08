# (e) Android — pas commencé

- [ ] Crate `ffi` (UniFFI) : aucune clé ne remonte côté Kotlin
- [ ] Choix du stockage : SQLCipher ou KV chiffré (décision à prendre ici)
- [ ] Keystore / StrongBox, mot de passe par conversation (Argon2id), boîte scellée (§7)
- [ ] Service WebSocket persistant, puis UnifiedPush
- [ ] allowBackup=false, FLAG_SECURE, notifications sans contenu, verrouillage auto, limite d'essais
