# Castellum

Cryptography for Dart and Flutter, written from scratch for today's
requirements: constant-time code, post-quantum and hybrid algorithms, one
safe API for applications, and every algorithm checked against the
official test vectors on every platform Dart runs on.

- **Safe by default.** Applications ask for "encrypt", "sign" or "hash a
  password", not for an algorithm. Keys live in key sets with rotation;
  nonces are never visible; every ciphertext commits to its key;
  verification throws instead of returning `false`.
- **Post-quantum now.** ML-KEM, ML-DSA, X-Wing and Composite ML-DSA, with
  hybrid encryption (HPKE) and hybrid signatures as the defaults.
- **Constant time.** Operations on secret keys take the same steps for
  every key: bitsliced AES without tables, fixed-length Montgomery
  arithmetic for elliptic curves and RSA, blinded private-key operations.
- **Checked against the standards.** NIST CAVP, the RFC appendices,
  Wycheproof and the IETF drafts' vectors, on the Dart VM, in Chrome and
  Node (dart2js and dart2wasm), on two Dart SDKs, and inside Cloudflare
  Workers.
- **Pure Dart, no dependencies.** The same code everywhere; providers for
  WebCrypto and platform libraries can be put in front without changing
  application code.

## Install

```sh
dart pub add castellum
```

[![pub package](https://img.shields.io/pub/v/castellum.svg)](https://pub.dev/packages/castellum)

Dart SDK 3.13 or later.

## Quick start

```dart
import 'dart:convert';

import 'package:castellum/safe.dart';

// Authenticated encryption: AES-256-GCM-SIV, key-committing.
final keys = await KeySetManager.generate(Templates.aead);
final aead = await keys.aead();
final box = await aead.encrypt(utf8.encode('secret'), associatedData: userId);
final back = await aead.decrypt(box, associatedData: userId);

// The key set is stored only encrypted: here under a password (Argon2id).
final stored = await keys.encryptWithPassword(password);
final again = await KeySet.decryptWithPassword(stored, password);

// Rotation: new data with the new key, old data stays readable.
final rotated = await KeySetManager(keys).rotate(Templates.aead);

// Hybrid post-quantum signature: ML-DSA-65 + Ed25519 (RFC 10073).
final signing = await KeySetManager.generate(Templates.signature);
final signature = await (await signing.signer()).sign(message);
await (await signing.publicKeySet().verifier()).verify(signature, message);
```

A runnable version is in [example/example.dart](example/example.dart).

## Three libraries

| Library | For whom |
|---|---|
| `package:castellum/safe.dart` | Applications: authenticated encryption (also streaming and deterministic), hybrid post-quantum encryption (HPKE with X-Wing), hybrid post-quantum signatures (Composite ML-DSA), MACs, key derivation, password hashing; key sets with rotation and versioned formats; one error per kind of failure. [doc/SAFE_API.md](doc/SAFE_API.md) |
| `package:castellum/core.dart` | Building with blocks: one contract per kind (AEAD, KEM, signature, hash, MAC, KDF, password KDF, random, key agreement, public-key encryption, key formats, HPKE), swappable providers, a policy, and a CycloneDX report of the algorithms used. [doc/DESIGN.md](doc/DESIGN.md) |
| `package:castellum/primitives.dart` | Protocol implementers: the modern algorithms on bytes (ML-KEM, ML-DSA, Composite ML-DSA, X25519/X448, Ed25519/Ed448, HPKE, AES-GCM-SIV, AES-GCM, XChaCha20-Poly1305). No safety net. |

## Algorithms

| Kind | Recommended | For compatibility (off by default) |
|---|---|---|
| Authenticated encryption | AES-256-GCM-SIV, AES-256-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305 | AES-128-GCM |
| Key encapsulation | ML-KEM-768/1024, X-Wing, MLKEM768-P256, MLKEM1024-P384 | ML-KEM-512 |
| Signatures | ML-DSA-65/87, Composite ML-DSA (RFC 10073) | ML-DSA-44, Ed25519, Ed448, ECDSA P-256/384/521, RSA-PSS |
| Key agreement | inside HPKE and the hybrid KEMs | X25519, X448, ECDH P-256/384/521 |
| Public-key encryption | HPKE (RFC 9180) | RSA-OAEP |
| Hashes | SHA-256/384/512, SHA3-256/384/512, SHAKE128/256, TurboSHAKE128/256 | |
| MACs | HMAC-SHA-256/384/512, KMAC128/256 | |
| Key derivation | HKDF-SHA-256/384/512 | |
| Password hashing | Argon2id | scrypt, PBKDF2 |
| Key formats | SPKI, PKCS #8 (also password-protected), SEC 1, PKCS #1, PEM, raw | |

Classical public-key algorithms on their own are for working with
existing systems (certificates, tokens, stored data) and need
`Policy(allowCompatibility: true)`; in new designs they appear only inside
hybrids.

Outside the library, the status of these algorithms changes: on
2026-12-30 NIST deprecated P-256 and Ed25519 (no new signatures with them
alone after 2027-12-31; as one half of a hybrid they stay allowed). What
standards bodies and regulators say, with dates and links:
[doc/ALGORITHM_STATUS.md](doc/ALGORITHM_STATUS.md).

## How it is checked

Every algorithm runs its official vectors: NIST CAVP (SHA-1, SHA-2,
SHA-3, SHAKE, AES, AES-GCM, ECDSA, RSA), the appendices of the RFCs (8032,
8439, 8452, 9106, 9180, 7914, 6979, 10073 and others), Project Wycheproof
(AEADs, ECDSA, ECDH, EdDSA, XDH, RSA, ML-KEM, ML-DSA, HPKE) and the IETF
drafts for X-Wing and hybrid KEMs. The whole suite runs on the Dart VM, in
Chrome and Node with dart2js and with dart2wasm, on the oldest supported
and the current Dart SDK, and a self-test runs inside workerd (Cloudflare
Workers).

Byte formats of the safe API are fixed and versioned, with stored vectors
that must stay readable: [doc/SAFE_FORMAT.md](doc/SAFE_FORMAT.md).

## Status

`1.0.0-dev`: the API may still change before 1.0.0. The library has not
had an independent security audit yet.

## Reporting a vulnerability

Please write to vitaliy@quietapps.app; see [SECURITY.md](SECURITY.md).

## Licence

MIT, see [LICENSE](LICENSE). The Wycheproof test vectors under `test/` and
`packages/castellum_test_vectors/` are Apache 2.0 (see
[test/wycheproof/LICENSE](test/wycheproof/LICENSE)).
