# (c) Relais — pas commencé

Spec §6. Rust, axum/tokio, réutilise le crate `protocol`.

- [ ] Écrire d'abord dans la spec §6 : inscription par code d'invitation à usage unique
- [ ] Trait `Storage` + implémentation redb
- [ ] Inscription par code d'invitation (usage unique, expiration)
- [ ] Authentification par défi signé (§6) : nonce à usage unique, 60 s
- [ ] Publication / récupération des bundles de prekeys
- [ ] File d'attente par appareil, suppression à l'ack, TTL 14 j
- [ ] WebSocket sur TLS 1.3 ; configuration uniquement par variables d'environnement

Tests exigés : chaque endpoint, rejeu de nonce, code d'invitation réutilisé, TTL, `Storage`
testé avec une implémentation mémoire et redb.
