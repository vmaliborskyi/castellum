// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// The catalogue of algorithms the core knows (doc/DESIGN.md, 1.1).
/// A provider can only offer algorithms listed here, so that policy and
/// the report always have a description to work with.
library src.core.catalog;

import '../primitives/composite_ml_dsa.dart';
import '../primitives/ml_dsa.dart';

import 'algorithm.dart';

abstract final class Algorithms {
  static const aes256GcmSiv = AlgorithmInfo(
    'AES-256-GCM-SIV',
    AlgorithmKind.aead,
    category: 5,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.recommended,
    standards: ['RFC 8452'],
    cbomPrimitive: 'ae',
  );

  static const aes256Gcm = AlgorithmInfo(
    'AES-256-GCM',
    AlgorithmKind.aead,
    category: 5,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.recommended,
    standards: ['NIST SP 800-38D'],
    cbomPrimitive: 'ae',
    oid: '2.16.840.1.101.3.4.1.46',
  );

  static const aes128Gcm = AlgorithmInfo(
    'AES-128-GCM',
    AlgorithmKind.aead,
    category: 1,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.compatibility,
    standards: ['NIST SP 800-38D'],
    cbomPrimitive: 'ae',
    oid: '2.16.840.1.101.3.4.1.6',
  );

  static const chacha20Poly1305 = AlgorithmInfo(
    'ChaCha20-Poly1305',
    AlgorithmKind.aead,
    category: 5,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.recommended,
    standards: ['RFC 8439'],
    cbomPrimitive: 'ae',
    oid: '1.2.840.113549.1.9.16.3.18',
  );

  static const xchacha20Poly1305 = AlgorithmInfo(
    'XChaCha20-Poly1305',
    AlgorithmKind.aead,
    category: 5,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.recommended,
    standards: ['draft-irtf-cfrg-xchacha-03'],
    cbomPrimitive: 'ae',
  );

  static const mlKem512 = AlgorithmInfo(
    'ML-KEM-512',
    AlgorithmKind.kem,
    category: 1,
    quantum: QuantumSafety.postQuantum,
    status: AlgorithmStatus.compatibility,
    standards: ['FIPS 203'],
    cbomPrimitive: 'kem',
    oid: '2.16.840.1.101.3.4.4.1',
  );

  static const mlKem768 = AlgorithmInfo(
    'ML-KEM-768',
    AlgorithmKind.kem,
    category: 3,
    quantum: QuantumSafety.postQuantum,
    status: AlgorithmStatus.recommended,
    standards: ['FIPS 203'],
    cbomPrimitive: 'kem',
    oid: '2.16.840.1.101.3.4.4.2',
  );

  static const mlKem1024 = AlgorithmInfo(
    'ML-KEM-1024',
    AlgorithmKind.kem,
    category: 5,
    quantum: QuantumSafety.postQuantum,
    status: AlgorithmStatus.recommended,
    standards: ['FIPS 203'],
    cbomPrimitive: 'kem',
    oid: '2.16.840.1.101.3.4.4.3',
  );

  static const xWing = AlgorithmInfo(
    'X-Wing',
    AlgorithmKind.kem,
    category: 3,
    quantum: QuantumSafety.hybrid,
    status: AlgorithmStatus.recommended,
    standards: ['draft-connolly-cfrg-xwing-kem-11'],
    cbomPrimitive: 'kem',
  );

  static const mlkem768P256 = AlgorithmInfo(
    'MLKEM768-P256',
    AlgorithmKind.kem,
    category: 3,
    quantum: QuantumSafety.hybrid,
    status: AlgorithmStatus.recommended,
    standards: ['draft-irtf-cfrg-concrete-hybrid-kems-04'],
    cbomPrimitive: 'kem',
  );

  static const mlkem1024P384 = AlgorithmInfo(
    'MLKEM1024-P384',
    AlgorithmKind.kem,
    category: 5,
    quantum: QuantumSafety.hybrid,
    status: AlgorithmStatus.recommended,
    standards: ['draft-irtf-cfrg-concrete-hybrid-kems-04'],
    cbomPrimitive: 'kem',
  );

  static const mlDsa44 = AlgorithmInfo(
    'ML-DSA-44',
    AlgorithmKind.signature,
    category: 2,
    quantum: QuantumSafety.postQuantum,
    status: AlgorithmStatus.compatibility,
    standards: ['FIPS 204'],
    cbomPrimitive: 'signature',
    oid: '2.16.840.1.101.3.4.3.17',
  );

  static const mlDsa65 = AlgorithmInfo(
    'ML-DSA-65',
    AlgorithmKind.signature,
    category: 3,
    quantum: QuantumSafety.postQuantum,
    status: AlgorithmStatus.recommended,
    standards: ['FIPS 204'],
    cbomPrimitive: 'signature',
    oid: '2.16.840.1.101.3.4.3.18',
  );

  static const mlDsa87 = AlgorithmInfo(
    'ML-DSA-87',
    AlgorithmKind.signature,
    category: 5,
    quantum: QuantumSafety.postQuantum,
    status: AlgorithmStatus.recommended,
    standards: ['FIPS 204'],
    cbomPrimitive: 'signature',
    oid: '2.16.840.1.101.3.4.3.19',
  );

  static const ed25519 = AlgorithmInfo(
    'Ed25519',
    AlgorithmKind.signature,
    category: 1,
    quantum: QuantumSafety.none,
    status: AlgorithmStatus.compatibility,
    standards: ['RFC 8032'],
    cbomPrimitive: 'signature',
    oid: '1.3.101.112',
  );

  static const ed448 = AlgorithmInfo(
    'Ed448',
    AlgorithmKind.signature,
    category: 3,
    quantum: QuantumSafety.none,
    status: AlgorithmStatus.compatibility,
    standards: ['RFC 8032'],
    cbomPrimitive: 'signature',
    oid: '1.3.101.113',
  );

  static const sha256 = AlgorithmInfo(
    'SHA-256',
    AlgorithmKind.hash,
    category: 2,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.recommended,
    standards: ['FIPS 180-4'],
    cbomPrimitive: 'hash',
    oid: '2.16.840.1.101.3.4.2.1',
  );

  static const sha384 = AlgorithmInfo(
    'SHA-384',
    AlgorithmKind.hash,
    category: 4,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.recommended,
    standards: ['FIPS 180-4'],
    cbomPrimitive: 'hash',
    oid: '2.16.840.1.101.3.4.2.2',
  );

  static const sha512 = AlgorithmInfo(
    'SHA-512',
    AlgorithmKind.hash,
    category: 5,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.recommended,
    standards: ['FIPS 180-4'],
    cbomPrimitive: 'hash',
    oid: '2.16.840.1.101.3.4.2.3',
  );

  static const sha3256 = AlgorithmInfo(
    'SHA3-256',
    AlgorithmKind.hash,
    category: 2,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.recommended,
    standards: ['FIPS 202'],
    cbomPrimitive: 'hash',
    oid: '2.16.840.1.101.3.4.2.8',
  );

  static const sha3384 = AlgorithmInfo(
    'SHA3-384',
    AlgorithmKind.hash,
    category: 4,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.recommended,
    standards: ['FIPS 202'],
    cbomPrimitive: 'hash',
    oid: '2.16.840.1.101.3.4.2.9',
  );

  static const sha3512 = AlgorithmInfo(
    'SHA3-512',
    AlgorithmKind.hash,
    category: 5,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.recommended,
    standards: ['FIPS 202'],
    cbomPrimitive: 'hash',
    oid: '2.16.840.1.101.3.4.2.10',
  );

  static const shake128 = AlgorithmInfo(
    'SHAKE128',
    AlgorithmKind.hash,
    category: 1,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.recommended,
    standards: ['FIPS 202'],
    cbomPrimitive: 'xof',
    oid: '2.16.840.1.101.3.4.2.11',
  );

  static const shake256 = AlgorithmInfo(
    'SHAKE256',
    AlgorithmKind.hash,
    category: 5,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.recommended,
    standards: ['FIPS 202'],
    cbomPrimitive: 'xof',
    oid: '2.16.840.1.101.3.4.2.12',
  );

  static const turboshake128 = AlgorithmInfo(
    'TurboSHAKE128',
    AlgorithmKind.hash,
    category: 1,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.recommended,
    standards: ['RFC 9861'],
    cbomPrimitive: 'xof',
  );

  static const turboshake256 = AlgorithmInfo(
    'TurboSHAKE256',
    AlgorithmKind.hash,
    category: 5,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.recommended,
    standards: ['RFC 9861'],
    cbomPrimitive: 'xof',
  );

  static const hmacSha256 = AlgorithmInfo(
    'HMAC-SHA-256',
    AlgorithmKind.mac,
    category: 2,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.recommended,
    standards: ['RFC 2104', 'FIPS 198-1'],
    cbomPrimitive: 'mac',
    oid: '1.2.840.113549.2.9',
  );

  static const hmacSha384 = AlgorithmInfo(
    'HMAC-SHA-384',
    AlgorithmKind.mac,
    category: 4,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.recommended,
    standards: ['RFC 2104', 'FIPS 198-1'],
    cbomPrimitive: 'mac',
    oid: '1.2.840.113549.2.10',
  );

  static const hmacSha512 = AlgorithmInfo(
    'HMAC-SHA-512',
    AlgorithmKind.mac,
    category: 5,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.recommended,
    standards: ['RFC 2104', 'FIPS 198-1'],
    cbomPrimitive: 'mac',
    oid: '1.2.840.113549.2.11',
  );

  static const kmac128 = AlgorithmInfo(
    'KMAC128',
    AlgorithmKind.mac,
    category: 1,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.recommended,
    standards: ['NIST SP 800-185'],
    cbomPrimitive: 'mac',
    oid: '2.16.840.1.101.3.4.2.19',
  );

  static const kmac256 = AlgorithmInfo(
    'KMAC256',
    AlgorithmKind.mac,
    category: 5,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.recommended,
    standards: ['NIST SP 800-185'],
    cbomPrimitive: 'mac',
    oid: '2.16.840.1.101.3.4.2.20',
  );

  static const hkdfSha256 = AlgorithmInfo(
    'HKDF-SHA-256',
    AlgorithmKind.kdf,
    category: 2,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.recommended,
    standards: ['RFC 5869'],
    cbomPrimitive: 'kdf',
  );

  static const hkdfSha384 = AlgorithmInfo(
    'HKDF-SHA-384',
    AlgorithmKind.kdf,
    category: 4,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.recommended,
    standards: ['RFC 5869'],
    cbomPrimitive: 'kdf',
  );

  static const hkdfSha512 = AlgorithmInfo(
    'HKDF-SHA-512',
    AlgorithmKind.kdf,
    category: 5,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.recommended,
    standards: ['RFC 5869'],
    cbomPrimitive: 'kdf',
  );

  static const argon2id = AlgorithmInfo(
    'Argon2id',
    AlgorithmKind.passwordKdf,
    category: 0,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.recommended,
    standards: ['RFC 9106'],
    cbomPrimitive: 'kdf',
  );

  static const scrypt = AlgorithmInfo(
    'scrypt',
    AlgorithmKind.passwordKdf,
    category: 0,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.compatibility,
    standards: ['RFC 7914'],
    cbomPrimitive: 'kdf',
  );

  static const pbkdf2HmacSha256 = AlgorithmInfo(
    'PBKDF2-HMAC-SHA-256',
    AlgorithmKind.passwordKdf,
    category: 0,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.compatibility,
    standards: ['RFC 8018', 'NIST SP 800-132'],
    cbomPrimitive: 'kdf',
    oid: '1.2.840.113549.1.5.12',
  );

  static const osRandom = AlgorithmInfo(
    'OS',
    AlgorithmKind.random,
    category: 0,
    quantum: QuantumSafety.symmetric,
    status: AlgorithmStatus.recommended,
    standards: ['platform generator'],
    cbomPrimitive: 'drbg',
  );

  static const x25519 = AlgorithmInfo(
    'X25519',
    AlgorithmKind.keyAgreement,
    category: 1,
    quantum: QuantumSafety.none,
    status: AlgorithmStatus.compatibility,
    standards: ['RFC 7748'],
    cbomPrimitive: 'key-agree',
    oid: '1.3.101.110',
  );

  static const x448 = AlgorithmInfo(
    'X448',
    AlgorithmKind.keyAgreement,
    category: 3,
    quantum: QuantumSafety.none,
    status: AlgorithmStatus.compatibility,
    standards: ['RFC 7748'],
    cbomPrimitive: 'key-agree',
    oid: '1.3.101.111',
  );

  static const ecdhP256 = AlgorithmInfo(
    'ECDH-P256',
    AlgorithmKind.keyAgreement,
    category: 1,
    quantum: QuantumSafety.none,
    status: AlgorithmStatus.compatibility,
    standards: ['NIST SP 800-56A', 'SEC 1'],
    cbomPrimitive: 'key-agree',
  );

  static const ecdhP384 = AlgorithmInfo(
    'ECDH-P384',
    AlgorithmKind.keyAgreement,
    category: 3,
    quantum: QuantumSafety.none,
    status: AlgorithmStatus.compatibility,
    standards: ['NIST SP 800-56A', 'SEC 1'],
    cbomPrimitive: 'key-agree',
  );

  static const ecdhP521 = AlgorithmInfo(
    'ECDH-P521',
    AlgorithmKind.keyAgreement,
    category: 5,
    quantum: QuantumSafety.none,
    status: AlgorithmStatus.compatibility,
    standards: ['NIST SP 800-56A', 'SEC 1'],
    cbomPrimitive: 'key-agree',
  );

  /// Signatures are r || s of fixed length (IEEE P1363), as in WebCrypto
  /// and JOSE.
  static const ecdsaP256Sha256 = AlgorithmInfo(
    'ECDSA-P256-SHA256',
    AlgorithmKind.signature,
    category: 1,
    quantum: QuantumSafety.none,
    status: AlgorithmStatus.compatibility,
    standards: ['FIPS 186-5'],
    cbomPrimitive: 'signature',
    oid: '1.2.840.10045.4.3.2',
  );

  static const ecdsaP384Sha384 = AlgorithmInfo(
    'ECDSA-P384-SHA384',
    AlgorithmKind.signature,
    category: 3,
    quantum: QuantumSafety.none,
    status: AlgorithmStatus.compatibility,
    standards: ['FIPS 186-5'],
    cbomPrimitive: 'signature',
    oid: '1.2.840.10045.4.3.3',
  );

  static const ecdsaP521Sha512 = AlgorithmInfo(
    'ECDSA-P521-SHA512',
    AlgorithmKind.signature,
    category: 5,
    quantum: QuantumSafety.none,
    status: AlgorithmStatus.compatibility,
    standards: ['FIPS 186-5'],
    cbomPrimitive: 'signature',
    oid: '1.2.840.10045.4.3.4',
  );

  /// RSASSA-PSS with SHA-256, MGF1-SHA-256, 32-byte salt; new keys 3072
  /// bits; keys of 2048 bits and more are accepted.
  static const rsaPssSha256 = AlgorithmInfo(
    'RSA-PSS-SHA256',
    AlgorithmKind.signature,
    category: 1,
    quantum: QuantumSafety.none,
    status: AlgorithmStatus.compatibility,
    standards: ['RFC 8017'],
    cbomPrimitive: 'signature',
    oid: '1.2.840.113549.1.1.10',
  );

  /// RSAES-OAEP with SHA-256 and MGF1-SHA-256 (as WebCrypto); new keys
  /// 3072 bits.
  static const rsaOaepSha256 = AlgorithmInfo(
    'RSA-OAEP-SHA256',
    AlgorithmKind.publicKeyEncryption,
    category: 1,
    quantum: QuantumSafety.none,
    status: AlgorithmStatus.compatibility,
    standards: ['RFC 8017'],
    cbomPrimitive: 'pke',
    oid: '1.2.840.113549.1.1.7',
  );

  /// The 16 Composite ML-DSA algorithms of RFC 10073 that are offered
  /// (hybrid signatures; the two on brainpool curves are not, the three
  /// with RSA PKCS #1 v1.5 verify only).
  static final List<AlgorithmInfo> composites = [
    for (final c in CompositeMlDsa.values)
      AlgorithmInfo(
        c.name,
        AlgorithmKind.signature,
        category: identical(c.mlDsa, MlDsa.mlDsa44)
            ? 2
            : identical(c.mlDsa, MlDsa.mlDsa65)
            ? 3
            : 5,
        quantum: QuantumSafety.hybrid,
        // PKCS #1 v1.5 composites: verification of existing signatures only
        // (PKCS #1 v1.5 signing is not offered).
        status: c.name.contains('PKCS15')
            ? AlgorithmStatus.compatibility
            : AlgorithmStatus.recommended,
        standards: const ['RFC 10073'],
        cbomPrimitive: 'signature',
        oid: c.oid,
      ),
  ];

  static final List<AlgorithmInfo> all = [
    aes256GcmSiv,
    aes256Gcm,
    aes128Gcm,
    chacha20Poly1305,
    xchacha20Poly1305,
    mlKem512,
    mlKem768,
    mlKem1024,
    xWing,
    mlkem768P256,
    mlkem1024P384,
    mlDsa44,
    mlDsa65,
    mlDsa87,
    ed25519,
    ed448,
    sha256,
    sha384,
    sha512,
    sha3256,
    sha3384,
    sha3512,
    shake128,
    shake256,
    turboshake128,
    turboshake256,
    hmacSha256,
    hmacSha384,
    hmacSha512,
    kmac128,
    kmac256,
    hkdfSha256,
    hkdfSha384,
    hkdfSha512,
    argon2id,
    scrypt,
    pbkdf2HmacSha256,
    osRandom,
    x25519,
    x448,
    ecdhP256,
    ecdhP384,
    ecdhP521,
    ecdsaP256Sha256,
    ecdsaP384Sha384,
    ecdsaP521Sha512,
    rsaPssSha256,
    rsaOaepSha256,
    ...composites,
  ];

  static final Map<String, AlgorithmInfo> _byId = {
    for (final a in all) a.id: a,
  };

  /// The description of [id], or null when the core does not know it.
  static AlgorithmInfo? byId(String id) => _byId[id];
}
