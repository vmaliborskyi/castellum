# Castellum core: modular blocks, swappable providers

The core (`package:castellum/core.dart`) gives every kind of
cryptographic block one contract, puts the implementations behind
providers that can be swapped, checks every request against one policy,
and reports what was used. The safe API (`package:castellum/safe.dart`,
doc/SAFE_API.md) is built on it.

Why this shape:

- Crypto agility (NIST CSWP 39): algorithms and implementations must be
  replaceable without stopping the systems that use them.
- Intent-based APIs: applications say what they need, algorithms of one
  kind share one input/output shape, policy is set in one place,
  providers are interchangeable behind one interface.
- Platforms move: browsers add ML-KEM, ML-DSA, ChaCha20-Poly1305 and
  X-Wing to WebCrypto; phones and desktops have system libraries. A
  provider for each can stand in front of the Dart code without changing
  the applications.
- Cryptographic bills of materials (CycloneDX CBOM) are expected from
  software that uses cryptography.

## 1. Kinds of blocks and their rules

### 1.1 The kinds

| Kind | Operations | Algorithms in the Dart provider |
|---|---|---|
| `Aead` | `seal`, `open` | AES-256-GCM-SIV, AES-128/256-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305 |
| `Kem` | `generateKeyPair`, `encapsulate`, `decapsulate` | ML-KEM-512/768/1024, X-Wing, MLKEM768-P256, MLKEM1024-P384 |
| `Signature` | `generateKeyPair`, `sign`, `verify` | ML-DSA-44/65/87, Composite ML-DSA (16; the three with RSA PKCS #1 v1.5 verify only), Ed25519, Ed448, ECDSA P-256/384/521, RSA-PSS-SHA256 |
| `Hash` | `digest`, `stream` | SHA-256/384/512, SHA3-256/384/512, SHAKE128/256, TurboSHAKE128/256 |
| `Mac` | `compute`, `verify` (with a tag length: HMAC truncated, KMAC of that length) | HMAC-SHA-256/384/512, KMAC128/256 |
| `Kdf` | `derive`; HKDF also `extract`, `expand` (`crypto.hkdf`) | HKDF-SHA-256/384/512 |
| `PasswordKdf` | `derive` (with work limits) | Argon2id, scrypt, PBKDF2-HMAC-SHA-256 |
| `Random` | `bytes` | the platform's cryptographic generator |
| `KeyAgreement` | `generateKeyPair`, `agree` | X25519, X448, ECDH P-256/384/521 |
| `PublicKeyEncryption` | `encrypt`, `decrypt` | RSA-OAEP-SHA256 |
| `KeyCodec` (`crypto.keys`) | `encode…`, `decode…` for public and private keys, PEM | SPKI, PKCS #8 (also password-protected), SEC 1, PKCS #1, PEM, raw |

HPKE and the safe recipes are not kinds: they are compositions of kinds
(KEM + KDF + AEAD), so a better KEM or AEAD from any provider improves them
without changing them.

HPKE (`Hpke`): RFC 9180 base and PSK modes over `Kem` or, for DHKEM,
`KeyAgreement`; `Kdf` (HKDF extract and expand); `Aead`, or none for
export only. Every part is taken from the `Crypto` it is given, so policy,
provider and report apply to each. The authenticated modes are not
offered (HPKE-bis drops them). Context operations run in call order, so a
nonce is never used twice even when calls are not awaited one by one.
Checked with every RFC 9180 and draft-ietf-hpke-pq vector of a suite the
core has.

Places are kept for algorithms that are coming: SLH-DSA (FIPS 205,
`Signature`), FN-DSA (FIPS 206, `Signature`), HQC (`Kem`).

Key and signature formats at the contracts (other formats through
`KeyCodec`): ML-KEM and ML-DSA private keys are seeds (RFC 9935, 9881);
Composite ML-DSA keys as RFC 10073; EdDSA and XDH raw RFC 8032 / 7748
keys; EC public keys uncompressed SEC 1 points and private keys the scalar
of field length; RSA keys PKCS #1 DER (new keys 3072 bits, at least 2048
accepted); ECDSA signatures r || s of fixed length (IEEE P1363, as
WebCrypto and JOSE), with DER conversion helpers.

Rules of `KeyCodec`:

- A key read from a file knows its algorithm. Where the file does not say
  it — `rsaEncryption` keys (RSA-PSS or RSA-OAEP) and `id-ecPublicKey`
  keys (ECDSA or ECDH on the curve) — the caller names the algorithm;
  without it the key is refused as ambiguous. A file of another algorithm
  than the one named is refused.
- The policy applies to the algorithm of the key, on reading and writing.
  Password-protected PKCS #8 (PBKDF2 or scrypt with AES-CBC) is a format
  for exchange with other software and needs the compatibility policy;
  keys an application keeps for itself go into a key set (Argon2id +
  AEAD).
- ML-KEM and ML-DSA private keys are written in the seed form only, and
  read from the seed or the "both" form; a file with the expanded key
  only is refused.
- The hybrid KEMs (X-Wing, MLKEM768-P256, MLKEM1024-P384) have no
  standard SPKI or PKCS #8 form yet: raw format only, until the drafts fix
  one.
- Curves other than P-256, P-384 and P-521 are refused as unsupported.
  RSA keys shorter than 2048 bits are refused.
- Errors: `KeyInvalid` for any damaged, wrong or ambiguous key,
  `DecryptionFailed` for a wrong password (or damaged encrypted data),
  `UnsupportedAlgorithm`, `PolicyViolation`.

### 1.2 Rules for every kind

1. **One call does one whole job.** No init/update/finish sequence a
   caller can get wrong. Where data does not fit in memory, `Hash`, `Mac`
   and the streaming recipe take a `Stream<List<int>>`.
2. **Asynchronous.** Every operation returns a `Future`, so that a
   browser, a phone library or a hardware module can be used behind it.
3. **One shape per kind.** All algorithms of a kind take and return the
   same types, so changing the algorithm is changing a name.
4. **One error per failure class.** `DecryptionFailed`, `SignatureInvalid`
   (verify returns `false`; `SignatureInvalid` only from the recipes),
   `KeyInvalid`, `UnsupportedAlgorithm`, `PolicyViolation`. No algorithm-
   specific exceptions leave a provider.
5. **Keys are objects that know their algorithm.** `SecretKey`,
   `PrivateKey`, `PublicKey` carry the algorithm id and either their bytes
   or a provider handle (a non-extractable WebCrypto or Keystore key).
   A key of one algorithm cannot be used with another.
6. **Every algorithm describes itself** (`AlgorithmInfo`): id, kind, NIST
   security category, quantum safety (`none` / `hybrid` / `postQuantum`),
   status (`recommended` / `compatibility`), constant time (yes/no and on
   which platforms), standards (FIPS, RFC, draft), OID where there is one.
   Policy and the CBOM are built from these.
7. **No state between calls.** Implementations hold no message state; the
   nonce-reuse and key-usage questions are answered by the recipes and key
   sets above them.
8. **Inputs are checked before work.** Lengths, points, key consistency
   and cost parameters are checked by the contract layer for every
   provider, not left to each implementation.

## 2. The switch: providers, policy, report

### 2.1 Providers

A provider is a set of implementations of some algorithms of some kinds:

| Provider | Where | Status |
|---|---|---|
| Dart (`DartProvider`) | everywhere: VM, AOT, dart2js, dart2wasm | built in |
| Browser | WebCrypto, including the new algorithms | planned |
| Native | phones and desktops (system libraries through FFI) | planned |
| Others | another library, hardware, a cloud KMS | anyone can write one |

Each provider answers `supports(algorithm)` honestly for the platform it
runs on (a browser that lacks ML-KEM says no).

### 2.2 Choosing

`Crypto` holds an ordered list of providers. For an algorithm it takes the
first provider that supports it and that the policy allows. The Dart
provider is always last and always present, so every algorithm is
available everywhere. The choice is made once per algorithm and recorded.

### 2.3 Policy

One `Policy` object, set by the application, checked on every request:

- allowed statuses: `recommended` by default; `compatibility` only when
  the application enables it (`allowCompatibility`). Compatibility covers
  classical public-key algorithms on their own (Ed25519, Ed448, ECDSA,
  RSA-PSS, RSA-OAEP, X25519, X448, ECDH) for reading certificates, tokens
  and existing data, and AES-128-GCM, ML-KEM-512, ML-DSA-44, scrypt and
  PBKDF2; in new designs classical public-key algorithms appear only
  inside hybrids;
- minimum security category (`minimumCategory`), and a deny list
  (`denied`) for urgent withdrawals: an algorithm can be switched off
  without a new release of the application;
- allowed providers (for example "Dart only" for reproducible builds).

### 2.4 Report

`Crypto.report()` returns what was used: algorithms, providers, versions,
standards, quantum safety, as a CycloneDX 1.6 cryptographic bill of
materials (CBOM). Applications can ship it with their own SBOM.

## 3. How implementations are checked

A provider is admitted only when it passes the conformance suite
(`test/core/src/conformance.dart`: the official vectors through the
contracts) on the platforms it claims, and differential tests against the
Dart provider for every algorithm it supports. Constant-time claims are
measured, not assumed.

The Dart provider itself is checked against the official vectors of every
algorithm (NIST CAVP, the RFC appendices, Wycheproof, the IETF drafts'
vectors) on the VM, in Chrome and Node (dart2js and dart2wasm), on two
Dart SDKs, and inside Cloudflare Workers (tool/workers).
