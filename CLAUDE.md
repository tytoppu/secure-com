# Projet : messagerie privée chiffrée (Android + relais Rust)

Messagerie privée chiffrée de bout en bout pour amis et famille (usage non public,
~10 utilisateurs). Projet portfolio d'un étudiant EPITA : code propre, README clair,
tests, historique git soigné.

## Règles non négociables
- Aucune primitive crypto maison : uniquement des bibliothèques auditées. On écrit le PROTOCOLE.
- La spec fait foi : docs/protocol.md. Toute divergence = on met d'abord la spec à jour.
- Crate `protocol` : #![forbid(unsafe_code)], zeroize sur tous les secrets, comparaisons
  à temps constant (subtle), aucun secret dans les logs ni dans les messages d'erreur.
- Toute nouvelle dépendance doit être justifiée (maintenance, audit, taille) ; Cargo.lock figé,
  cargo-audit et cargo-deny en CI.
- Interface Rust↔Kotlin (UniFFI) minimale : aucune clé ne remonte côté Kotlin.
- Android : allowBackup=false, FLAG_SECURE, pas de capture ni de presse-papiers pour les secrets.
- Jamais de secret, clé ou identifiant serveur dans git. Utiliser des variables d'environnement.
- Commits petits et atomiques ; tests verts avant chaque commit.
- Pas de ligne `Co-Authored-By` (ni autre attribution Claude) dans les commits ou les PR.
- Explique brièvement le "pourquoi" des choix de sécurité : l'auteur veut comprendre.
- Signale honnêtement toute faiblesse. Ne prétends jamais que c'est "plus sûr que Signal".

## Définition de "terminé" pour un composant crypto
Vecteurs de test connus, tests aller-retour, messages perdus/désordonnés/rejoués,
fuzzing du parseur, et une section dans docs/threat-model.md.

## Architecture
- Serveur relais "store-and-forward" sur un serveur perso (accès/config fournis plus tard,
  jamais dans git). Il ne voit JAMAIS de clair : seulement des blobs chiffrés + métadonnées
  minimales.
- Relais en Rust (axum/tokio), qui réutilise le crate `protocol`.
- Client : Android uniquement. Kotlin pour l'UI, cœur crypto en Rust via UniFFI.
  Pas de P2P. Appels hors périmètre.
- Connexion client↔serveur : WebSocket sur TLS 1.3 ; file d'attente côté serveur pour les
  destinataires hors ligne ; notifications sans Google : service Android WebSocket
  persistant d'abord, UnifiedPush ensuite.

## Menaces visées
Réseau, serveur compromis, adversaire quantique futur ("harvest now, decrypt later"),
vol du téléphone. docs/threat-model.md documente ce qui est couvert et ce qui ne l'est pas.

## Cryptographie
- Primitives auditées uniquement (libsodium ou équivalent) : X25519, Ed25519,
  XChaCha20-Poly1305, HKDF, ML-KEM-768, ML-DSA-65, Argon2id.
- Implémenté par nous, par-dessus :
  - X3DH hybride post-quantique (X25519 + ML-KEM-768) pour l'échange initial ;
  - Double Ratchet avec matériel post-quantique intégré (inspiré du "Triple Ratchet" de Signal) ;
  - identité Ed25519 + ML-DSA-65 ;
  - format de message versionné ;
  - gestion des prekeys ;
  - vérification des contacts par code/QR.
- Groupes : liste de membres signée par un admin, envoi individuel par membre (fan-out),
  voir docs/protocol.md §8.
- `KDF_RK` prend `dh_out || ss` dès la première implémentation (ss = 32 octets à zéro tant
  que le KEM n'est pas branché), pour ne jamais changer le format de dérivation ensuite.
- Stockage local chiffré + Android Keystore (SQLCipher ou KV chiffré : choix reporté à (e)).
  Aucun secret en clair sur le serveur.

## Relais
- Stockage derrière un trait `Storage` ; implémentation redb (pas SQLite).
- Inscription par code d'invitation à usage unique.
- Authentification du client par signature d'un défi (nonce) émis par le serveur.

## Stockage local et verrouillage (Android)
- Mot de passe PAR conversation : clé = Argon2id(mot de passe) combinée à une clé du
  Android Keystore (StrongBox si possible).
- Chaque conversation a une paire de clés locale ; les messages reçus sont rechiffrés vers
  sa clé publique puis le clair est effacé, ce qui permet de recevoir en arrière-plan sans
  déverrouiller.
- État du ratchet protégé par Keystore.
- Notifications sans contenu pour les conversations verrouillées, FLAG_SECURE,
  verrouillage automatique, limitation des tentatives de mot de passe.

## Méthode
1. Proposer un plan et la structure du dépôt, attendre l'accord avant d'implémenter.
2. Livrer par étapes :
   (a) spec du protocole (docs/protocol.md) + docs/threat-model.md, AVANT tout code ;
   (b) lib crypto (`protocol`) + tests ;
   (c) serveur relais ;
   (d) client en ligne de commande pour valider de bout en bout ;
   (e) client mobile Android ;
   (f) revue de sécurité (relecture spec vs code, threat model, dépendances, fuzzing long).
3. Tests : vecteurs de test connus, tests de propriété (aller-retour, messages perdus,
   désordonnés, rejoués), fuzzing du parseur de messages.
