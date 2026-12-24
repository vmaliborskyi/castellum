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
