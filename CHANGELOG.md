## Unreleased

- Docs: doc/ALGORITHM_STATUS.md records the status of the algorithms
  outside the library (NIST transitions of 2026-12-30, ECCG ACM 3.0), with
  dates and links; README points to it. No code changes.

## 1.0.0-dev.2

Security: timing side channels on secret data, found by our own audit
(measurements in the style of dudect and a scan of the dart2js output); no
known exploitation. Update, above all for web builds and for RSA. Details
and the rules the code now follows: doc/CONSTANT_TIME.md. Advisory:
GHSA-38cq-p77x-j8qh.

- Web (dart2js). dart2js compiles `x >> k`, `x % m` and `x ~/ m` into
  helpers that branch on the value, so time depended on secrets in: the
  P-256/384/521 private-key and nonce range checks, DHKEM, the CBC padding
  check, `CtModField` (zero and equality tests, Montgomery multiplication),
  ML-KEM and ML-DSA coefficient arithmetic, the ML-KEM implicit-rejection
  comparison, the X25519/X448 ladder bit, Poly1305, SHA-512, BLAKE2b and
  Argon2. Values of 2^31 or more passed through calls or kept in plain
  arrays made V8 allocate heap numbers in SHA-512 and Poly1305 (both are
  also faster now: SHA-512 about 5×).
- VM, AOT and Flutter. 64-bit values kept in a plain `List<int>` or passed
  to helpers that were not inlined were boxed, so time depended on the data
  in SHA-512 (about 20% between zero and random input), SHA-3/SHAKE,
  BLAKE2b, Poly1305 and AES (on the key).
- RSA. Key generation (bounds, trial division, gcd, Miller–Rabin), the
  checks of a private key, d, λ(n) and the CRT values no longer use BigInt
  on secret values. The private operation inverted modulo the secret
  primes with square-and-multiply on the bits of p − 2; it now uses the
  constant-time exponentiation, in fields set up without BigInt.
- HPKE DeriveKeyPair on P-256/384/521 checks the secret candidate without
  BigInt; the random blinding value of EC scalar multiplication is reduced
  without BigInt.
- New: doc/CONSTANT_TIME.md; tool/ct_audit (scan of the dart2js output
  against a list of reasoned exceptions); tool/timing covers every
  primitive with a secret key, in Node, Chrome and a Flutter app on
  Android.

## 1.0.0-dev.1

- Negative tests for every AEAD (AES-GCM, AES-GCM-SIV, ChaCha20-Poly1305,
  XChaCha20-Poly1305) and for the `Aead` and `DeterministicAead` recipes:
  forged tags on empty ciphertexts, inputs shorter than the tag, any damaged
  bit, truncation and extension, associated data, other nonces and keys, and
  nonces of the wrong length. No library code changed: every case already
  failed as it should.
- Shorter package description (pub.dev counts 60 to 180 characters).

## 1.0.0-dev.0

- First version of the rewritten core.
