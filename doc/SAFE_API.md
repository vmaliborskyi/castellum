# Castellum safe API

`package:castellum/safe.dart` is for application developers who are not
cryptographers: encrypt, sign and derive keys correctly without choosing
algorithms, nonces, parameters or formats, and keep working when
algorithms change over the years. Byte formats: doc/SAFE_FORMAT.md. The
core it is built on: doc/DESIGN.md.

## 1. Goal

- One obvious way to do each common task ("recipes"), safe by default.
- Keys live in **key sets** with rotation from the start.
- Formats are fixed, versioned and readable for decades.
- The same API on the Dart VM, in Flutter apps (AOT), in browsers
  (dart2js, dart2wasm) and in Node.
- Asynchronous, so that platform key stores and hardware can be added
  without changing the API.
- Classical public-key algorithms only in hybrid with post-quantum ones.

What the developer gets: a handful of interfaces (§5), a list of named
templates (§6), one exception per kind of failure (§9), and byte formats
documented with test vectors (§7, doc/SAFE_FORMAT.md).

## 2. Three layers

| Layer | Import | For whom | Stability |
|---|---|---|---|
| **Safe API** | `package:castellum/safe.dart` | applications | stable; formats never change meaning |
| **Core** | `package:castellum/core.dart` | building with blocks: contracts, providers, policy, report | stable contracts |
| **Primitives** ("hazmat") | `package:castellum/primitives.dart` | protocol implementers, tests, interoperability | stable signatures, no safety net: nonces, keys and parameters are the caller's job |

The safe API takes every algorithm from the core: every recipe takes an
optional `Crypto`, which chooses the providers and the policy and records
what was used (default `Crypto.standard`).

## 3. Keys and key sets

Modelled on Google Tink, which has a decade of field use.

- A **key** (`SafeKey`) = template + key material + **key ID** (32-bit,
  random, unique within the set) + **status** (`enabled`, `disabled`,
  `destroyed`).
- A **key set** (`KeySet`) = keys of one kind (all AEAD, or all signing,
  …) with exactly one **primary** key. New data is always produced with the
  primary key; reading uses the key named by the key ID in the data.
- **Rotation** without breaking old data: add a new key, make it primary,
  later disable and finally destroy the old one. `KeySetManager` does
  these steps (`generate`, `add`, `rotate`); a set is immutable, every
  change gives a new set. New keys come from the providers of the `Crypto`
  given to it.
- **Public key sets**: a signing or hybrid-decryption set yields a public
  set (`publicKeySet()`, only public keys) that can be shared freely.
- **Storage**: a key set is serialised only **encrypted** (§7.2) — with a
  password (`encryptWithPassword`, Argon2id), with another key set
  (`encryptWithKeySet`), or with a platform key store through the
  `KeyStore` interface (`encryptWithKeyStore`). Writing secret key material
  in clear needs an explicitly named function (`insecureCleartext()`), for
  tests and migrations.
- Key material is held in `Uint8List`s. Dart's garbage collector may copy
  memory, so secrets can outlive the objects that held them; this limit of
  the platform is documented, not hidden.

## 4. Asynchronous by design

Every operation returns a `Future`. Platform key stores (Android
Keystore, iOS Keychain and Secure Enclave, WebCrypto non-extractable keys)
are asynchronous; Argon2id and ML-DSA key generation are slow enough to be
moved to an isolate or a Web Worker; the API must not change when a
backend changes. The Dart provider completes the futures directly.

## 5. Interfaces (recipes)

```dart
abstract interface class Aead {            // small and medium data
  Future<Uint8List> encrypt(Uint8List plaintext, {Uint8List? associatedData});
  Future<Uint8List> decrypt(Uint8List ciphertext, {Uint8List? associatedData});
}
abstract interface class StreamingAead {   // files, backups: constant memory
  Stream<List<int>> encrypt(Stream<List<int>> plaintext, {Uint8List? associatedData});
  Stream<List<int>> decrypt(Stream<List<int>> ciphertext, {Uint8List? associatedData});
}
abstract interface class DeterministicAead { // same input → same output
  Future<Uint8List> encryptDeterministically(Uint8List plaintext, {Uint8List? associatedData});
  Future<Uint8List> decryptDeterministically(Uint8List ciphertext, {Uint8List? associatedData});
}
abstract interface class HybridEncrypt {   // to a recipient's public key set
  Future<Uint8List> encrypt(Uint8List plaintext, {Uint8List? contextInfo});
}
abstract interface class HybridDecrypt {
  Future<Uint8List> decrypt(Uint8List ciphertext, {Uint8List? contextInfo});
}
abstract interface class Signer {
  Future<Uint8List> sign(Uint8List message);
}
abstract interface class Verifier {
  Future<void> verify(Uint8List signature, Uint8List message); // throws on failure
}
abstract interface class Mac {
  Future<Uint8List> computeMac(Uint8List data);
  Future<void> verifyMac(Uint8List mac, Uint8List data); // constant time, throws
}
```

A recipe comes from its key set: `final aead = await keySet.aead();` — the
key set decides the algorithm, the code never names one. The same for
`streamingAead()`, `deterministicAead()`, `hybridEncrypt()`,
`hybridDecrypt()`, `signer()`, `verifier()` and `mac()`.

Without a key set:

- `Kdf.derive(secret, length: …, salt: …, info: …)`: keys from a
  high-entropy secret (HKDF-SHA-512).
- `PasswordHasher`: `hash` gives a self-describing PHC string, `verify`
  checks a password against it, `deriveKey` makes a key from a password
  (Argon2id, §6).
- `SecureRandomBytes.next(length)`: bytes from the platform's generator
  (§11).

Rules that hold for every recipe:

- **Nonces are never visible.** Each message gets a random 32-byte salt
  from which the message key and nonce are derived (doc/SAFE_FORMAT.md),
  so nonces never repeat in practice for any template, including GCM, and
  no per-key message counter is needed.
- **Committing AEAD.** Every safe AEAD ciphertext commits to its key
  (§7.1), so a ciphertext cannot be made to decrypt under two keys
  (partitioning-oracle and "invisible salamander" attacks).
- **Associated data** is optional and authenticated, never encrypted.
- **Verification functions throw** instead of returning `false`, so a
  forgotten check cannot pass silently.

## 6. Templates (named, versioned algorithm choices)

| Recipe | Template (the name is part of the format) | Contents | Default (`Templates`) |
|---|---|---|---|
| Aead | `AES256_GCM_SIV` | AES-256-GCM-SIV (RFC 8452), nonce-misuse resistant | **yes** (`Templates.aead`) |
| Aead | `XCHACHA20_POLY1305` | XChaCha20-Poly1305; fast without AES hardware | |
| Aead | `AES256_GCM` | AES-256-GCM | |
| StreamingAead | `AES256_GCM_HKDF_1MB` | per-stream key by HKDF, 1 MiB segments, STREAM construction (Hoang–Reyhanitabar–Rogaway–Vizár) | **yes** (`Templates.streamingAead`) |
| StreamingAead | `XCHACHA20_POLY1305_HKDF_1MB` | the same with XChaCha20-Poly1305 | |
| DeterministicAead | `AES256_GCM_SIV_DETERMINISTIC` | AES-GCM-SIV with a synthetic nonce from the input | **yes** (`Templates.deterministicAead`) |
| HybridEncrypt | `HPKE_XWING_HKDF_SHA256_AES256GCM` | HPKE (RFC 9180) base mode with the X-Wing KEM (X25519 + ML-KEM-768) | **yes** (`Templates.hybrid`) |
| HybridEncrypt | `HPKE_MLKEM1024_P384_HKDF_SHA384_AES256GCM` | for a higher post-quantum level (CNSA 2.0 style) | |
| Signer | `MLDSA65_ED25519` | Composite ML-DSA (RFC 10073), ML-DSA-65 + Ed25519 | **yes** (`Templates.signature`) |
| Signer | `MLDSA87_ED448` | Composite ML-DSA, ML-DSA-87 + Ed448 | |
| Signer | `MLDSA87_P384` | Composite ML-DSA, ML-DSA-87 + ECDSA P-384 | |
| Mac | `HMAC_SHA512_256` | HMAC-SHA-512, 256-bit tag | **yes** (`Templates.mac`) |
| Mac | `KMAC256` | NIST SP 800-185 | |

Password hashing (`PasswordHashing`, Argon2id, RFC 9106):
`argon2idModerate` 64 MiB, t = 3, p = 1 (the default);
`argon2idOwaspMin` 19 MiB, t = 2, p = 1 (the OWASP minimum, for weak
devices); `argon2idStrong` 256 MiB, t = 4, p = 1 (keys protecting stored
data).

## 7. Formats

All formats start with a format version; a version never changes
meaning, new versions are added. Integers are big-endian. Exact layouts
of every format, with stored test vectors: doc/SAFE_FORMAT.md.

### 7.1 Data produced by a key set (Aead, DeterministicAead, Mac, signatures)

```
0x01 | key ID (4) | template-specific body
```

For every AEAD template: `body = salt (32) | commitment (32) | ciphertext
| tag (16)`; the message key, the nonce and the commitment come from the
key by HKDF-SHA-512 with the salt, and the commitment is checked in
constant time before decryption.

### 7.2 Encrypted key set

```
"CSKS" | 0x01 | KEK type (1) | KEK parameters | AEAD ciphertext of the key set
```

KEK types: password (Argon2id parameters + salt), key set (key ID of the
wrapping key), platform key store (store name + key alias). The key set
itself is serialised in a deterministic binary form.

### 7.3 Streaming ciphertext

`0x01 | key ID | header (salt, nonce prefix) | segments`, each segment
authenticated with its index and a "last segment" flag, so truncation,
reordering and appending are detected.

## 8. Interoperability

- HPKE, Composite ML-DSA, X-Wing, ML-KEM, ML-DSA, AES-GCM-SIV, Argon2id,
  HKDF and KMAC follow their RFCs and FIPS byte for byte and are tested
  against their official vectors, so data can be exchanged with other
  implementations at the primitive level.
- The key-set framing (§7) is Castellum's own and is specified in
  doc/SAFE_FORMAT.md with vectors, so that an independent reader can be
  written in any language.

## 9. Errors

`CastellumException` with subclasses: `DecryptionFailed` (one type and one
message for every way a ciphertext can be wrong), `SignatureInvalid`,
`MacInvalid`, `KeyNotFound`, `KeySetInvalid`, `UnsupportedTemplate`,
`PlatformUnsupported`, and from the core `KeyInvalid`,
`UnsupportedAlgorithm`, `PolicyViolation`. Programming errors (wrong
arguments, misuse) are Dart `ArgumentError` and `StateError`.

## 10. Not offered

RSA, ECDSA or EdDSA alone, X25519 or ECDH alone (classical public-key
algorithms only in hybrid), AES-CBC/CTR/ECB, SHA-1, MD5, PBKDF2,
unauthenticated encryption of any kind. Where an application must talk to
existing systems that use classical algorithms, the core offers them with
the compatibility policy (doc/DESIGN.md, 2.3).

## 11. Randomness

`SecureRandomBytes` and every key generation use the platform's
generator: `Random.secure()` on the VM and in AOT (the operating system's
generator), `crypto.getRandomValues` in browsers, Node and Cloudflare
Workers. There is no user-seeded generator.

## 12. Tests

Every template: official vectors (RFC, FIPS, NIST), Wycheproof where
available, stored format vectors (`test/safe/data/format_vectors.dart`)
that must stay readable, negative tests (every field changed, truncation,
wrong key, wrong key ID, wrong associated data, reordered segments), on
the VM, dart2js and dart2wasm, in Chrome and Node.

## 13. Example

```dart
import 'dart:convert';

import 'package:castellum/safe.dart';

// once
final keys = await KeySetManager.generate(Templates.aead);
final stored = await keys.encryptWithPassword(password); // bytes to keep

// later
final keySet = await KeySet.decryptWithPassword(stored, password);
final aead = await keySet.aead();
final box = await aead.encrypt(utf8.encode('secret'), associatedData: userId);
final back = await aead.decrypt(box, associatedData: userId);

// rotation (old data stays readable)
final rotated = await KeySetManager(keySet).rotate(Templates.aead);
```
