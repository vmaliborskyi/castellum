# Castellum safe API — byte formats

Version 1, 2026.12.21. Implemented in `lib/src/safe/`; every format has
stored vectors in `test/safe/data/format_vectors.dart` that must stay
readable (the vectors are never regenerated to make a test pass).
Integers are big-endian. `||` is concatenation. HKDF is HKDF-SHA-512
(RFC 5869). A template id is two bytes (doc/SAFE_API.md, section 6):

| Template | Id |
|---|---|
| AES256_GCM_SIV | 0x0101 |
| XCHACHA20_POLY1305 | 0x0102 |
| AES256_GCM | 0x0103 |
| AES256_GCM_HKDF_1MB | 0x0201 |
| XCHACHA20_POLY1305_HKDF_1MB | 0x0202 |
| AES256_GCM_SIV_DETERMINISTIC | 0x0301 |
| HPKE_XWING_HKDF_SHA256_AES256GCM | 0x0401 |
| HPKE_MLKEM1024_P384_HKDF_SHA384_AES256GCM | 0x0402 |
| MLDSA65_ED25519 | 0x0501 |
| MLDSA87_ED448 | 0x0502 |
| MLDSA87_P384 | 0x0503 |
| HMAC_SHA512_256 | 0x0601 |
| KMAC256 | 0x0602 |

## 1. Key set (cleartext body)

```
0x01                       body version
kind (1)                   0 aead, 1 streamingAead, 2 deterministicAead,
                           3 hybrid, 4 signature, 5 mac
primary key id (4)
key count (2)
per key:
  key id (4)               random, non-zero, unique in the set
  status (1)               1 enabled, 2 disabled, 3 destroyed
  template id (2)
  secret length (4) || secret
  public length (4) || public
```

Secrets: 32 random bytes for AEAD, streaming, deterministic and MAC keys;
the KEM seed (32 bytes) for hybrid keys; the Composite ML-DSA private key
(ML-DSA seed || traditional private key, RFC 10073) for signature keys.
Public: the KEM encapsulation key or the composite public key; empty for
symmetric keys. A destroyed key has neither. The primary key must exist
and be enabled; all keys have the template kind of the set.

The body is stored only inside one of:

| Container | Layout |
|---|---|
| Password-protected | `"CSKS" 0x01 0x01 m(4) t(4) p(1) salt(16) nonce(12) AES-256-GCM-SIV(K, nonce, body, aad = everything before nonce)`, K = Argon2id(password, salt, m KiB, t, p, 32 bytes); default m = 262144, t = 4, p = 1; readers refuse m > 1 GiB or t > 16 by default |
| Wrapped with a key set | `"CSKS" 0x01 0x02 || Aead ciphertext (section 2) of body with associated data "CSKS" 0x01 0x02` |
| Public key set | `"CSPK" || body` with no secrets |
| Cleartext (tests and migration only) | `"CSKC" || body` |

## 2. Aead

```
0x01 || key id (4) || salt (32) || commitment (32) || ciphertext || tag (16)
```

`HKDF(ikm = key, salt = salt, info = "castellum aead v1" || template id)`
gives `message key (32) || nonce (12, or 24 for XChaCha20) ||
commitment (32)`. The AEAD of the template (AES-256-GCM-SIV, AES-256-GCM
or XChaCha20-Poly1305) encrypts with the message key and nonce, and with
associated data `header || user associated data`, where header is the 69
bytes before the ciphertext. The commitment is compared in constant time
before decryption. With a fresh random salt per message, nonces and
message keys never repeat in practice, so no per-key message limit has
to be counted (2^-128 collision probability after 2^64 messages).

## 3. DeterministicAead

```
0x01 || key id (4) || commitment (32) || ciphertext || tag (16)
```

`HKDF(ikm = key, salt = empty, info = "castellum daead v1" || template
id)` gives `message key (32) || commitment (32)`. AES-256-GCM-SIV with the
message key, a zero 12-byte nonce, and associated data `header (37) ||
user associated data`. Equal plaintexts with equal associated data give
equal ciphertexts; nothing else is revealed.

## 4. StreamingAead

```
header: 0x01 || key id (4) || log2(segment size) (1) || salt (32) || commitment (32)
then segments: ciphertext segment = AEAD(plaintext segment) (segment size bytes, the last one shorter)
```

`HKDF(ikm = key, salt = salt, info = "castellum stream v1" || template id
|| length of user associated data (4) || user associated data)` gives
`segment key (32) || nonce prefix (7; 19 for XChaCha20) || commitment
(32)`. Segment i is encrypted with nonce `prefix || i (4) || last (1)`,
last = 1 only for the final segment (which may be empty), and associated
data = header. Plaintext segments are segment size − 16 bytes. Default
segment size 1 MiB; 64 bytes to 16 MiB, powers of two. A stream has at
most 2^32 segments (i from 0 to 2^32 − 1): encryption refuses a longer one
and decryption rejects it, since the index would repeat a nonce. Truncation,
reordering, appending and a changed header are detected; plaintext is
released only per authenticated segment.

## 5. Hybrid encryption

```
0x01 || key id (4) || enc || ciphertext || tag (16)
```

HPKE (RFC 9180) base mode, single shot: X-Wing (MLKEM768-X25519) with
HKDF-SHA256 and AES-256-GCM, or MLKEM1024-P384 with HKDF-SHA384 and
AES-256-GCM (draft-ietf-hpke-pq-05). info = `"castellum hybrid v1" ||
template id || user context info`; aad = the first 5 bytes. enc is 1120
bytes (X-Wing) or 1665 bytes (MLKEM1024-P384).

## 6. Signature

```
0x01 || key id (4) || composite signature
```

Composite ML-DSA (RFC 10073) over `header (5) || message` with
application context `"castellum signature v1"`.

## 7. MAC

```
0x01 || key id (4) || tag (32)
```

Tag over `header (5) || data`: HMAC-SHA-512 truncated to 32 bytes, or
KMAC256 with customization `"castellum mac v1"` and 32-byte output.
Verified in constant time.

## 8. Password hashes

PHC strings `$argon2id$v=19$m=<KiB>,t=<iterations>,p=<lanes>$<salt>$<hash>`
(base64 without padding; 16-byte salt, 32-byte hash), compatible with
argon2-cffi and libargon2 (checked both ways with argon2-cffi 25.1.0).
