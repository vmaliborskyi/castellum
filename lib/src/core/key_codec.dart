// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Key formats for the core keys (doc/DESIGN.md, 1.1, `KeyCodec`):
/// SubjectPublicKeyInfo, PKCS#8 (also encrypted with a password), SEC 1,
/// PKCS#1, PEM text around any of them, and raw (the bytes the contracts
/// use).
///
/// The work is done by the strict encoder (`key_formats.dart`), so every
/// check it makes is made here too: strict DER, RSA keys
/// consistent, EC points on the curve, a public key stored with a private
/// key must belong to it, work limits on password-protected files.
///
/// Two formats carry no algorithm by themselves: an RSA key (`rsaEncryption`)
/// can be for RSA-PSS or RSA-OAEP, and an EC key (`id-ecPublicKey`) for
/// ECDSA or ECDH on its curve. For those the caller says which algorithm
/// the key is for; every other key names its algorithm in the file.
library src.core.key_codec;

import 'dart:typed_data';

import '../ec/curve.dart';
import '../keys/der.dart';
import '../keys/ec_keys.dart';
import '../keys/key_formats.dart';
import '../keys/rsa_keys.dart';
import '../primitives/kem.dart';
import '../primitives/okp_keys.dart';
import '../primitives/pq_keys.dart';
import '../rsa/rsa.dart';
import '../safe/errors.dart';

import 'algorithm.dart';
import 'catalog.dart';
import 'contracts.dart';
import 'keys.dart';
import 'policy.dart';

const _oidRsa = '1.2.840.113549.1.1.1';
const _oidEc = '1.2.840.10045.2.1';

/// Curves of the core, by the algorithms that use them.
final Map<String, EcCurve> _curveOfAlgorithm = {
  'ECDH-P256': EcCurve.p256,
  'ECDSA-P256-SHA256': EcCurve.p256,
  'ECDH-P384': EcCurve.p384,
  'ECDSA-P384-SHA384': EcCurve.p384,
  'ECDH-P521': EcCurve.p521,
  'ECDSA-P521-SHA512': EcCurve.p521,
};

/// The hybrid KEMs, which have no standard SPKI or PKCS#8 form yet
/// (draft-connolly-cfrg-xwing-kem, draft-irtf-cfrg-concrete-hybrid-kems):
/// raw keys only.
final Map<String, Kem> _hybridKems = {
  'X-Wing': Kem.xWing,
  'MLKEM768-P256': Kem.mlKem768P256,
  'MLKEM1024-P384': Kem.mlKem1024P384,
};

bool _isRsa(AlgorithmInfo a) =>
    a.id == Algorithms.rsaPssSha256.id || a.id == Algorithms.rsaOaepSha256.id;

/// The OID that names the key of [a] in SPKI and PKCS#8, or null when the
/// algorithm has no standard key format yet (the hybrid KEMs).
String? _keyOid(AlgorithmInfo a) {
  if (_isRsa(a)) return _oidRsa;
  if (_curveOfAlgorithm.containsKey(a.id)) return _oidEc;
  if (_hybridKems.containsKey(a.id)) return null;
  if (a.kind != AlgorithmKind.kem &&
      a.kind != AlgorithmKind.signature &&
      a.kind != AlgorithmKind.keyAgreement &&
      a.kind != AlgorithmKind.publicKeyEncryption) {
    return null;
  }
  return a.oid;
}

/// The core algorithms whose keys a file with [oid] (and, for EC, the
/// curve [curve]) can hold.
List<AlgorithmInfo> _candidates(String oid, EcCurve? curve) {
  if (oid == _oidRsa) {
    return [Algorithms.rsaPssSha256, Algorithms.rsaOaepSha256];
  }
  if (oid == _oidEc) {
    return [
      for (final a in Algorithms.all)
        if (identical(_curveOfAlgorithm[a.id], curve)) a,
    ];
  }
  return [
    for (final a in Algorithms.all)
      if (a.oid == oid &&
          (a.kind == AlgorithmKind.kem ||
              a.kind == AlgorithmKind.signature ||
              a.kind == AlgorithmKind.keyAgreement))
        a,
  ];
}

AlgorithmInfo _choose(
  List<AlgorithmInfo> candidates,
  AlgorithmInfo? wanted,
  String what,
) {
  if (candidates.isEmpty) {
    throw UnsupportedAlgorithm('$what holds a key the core does not know');
  }
  if (wanted != null) {
    for (final c in candidates) {
      if (c.id == wanted.id) return c;
    }
    throw KeyInvalid(
      '$what holds a ${candidates.map((c) => c.id).join(' / ')}'
      ' key, not a ${wanted.id} key',
    );
  }
  if (candidates.length == 1) return candidates.single;
  throw KeyInvalid(
    '$what can be a key for '
    '${candidates.map((c) => c.id).join(' or ')}: say which (algorithm:)',
  );
}

bool _equal(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  var d = 0;
  for (var i = 0; i < a.length; i++) {
    d |= a[i] ^ b[i];
  }
  return d == 0;
}

/// The Dart key codec. Every method checks the policy for the algorithm of
/// the key, and reports every failure through its Future: [KeyInvalid] for
/// a damaged or wrong key, [DecryptionFailed] for a wrong password (or a
/// damaged encrypted file — they cannot be told apart),
/// [UnsupportedAlgorithm] for a key the core does not have,
/// [PolicyViolation] for an algorithm the policy does not allow.
final class DartKeyCodec implements KeyCodec {
  final Policy policy;
  DartKeyCodec(this.policy);

  // ------------------------------------------------------------- public

  @override
  Future<Uint8List> encodePublicKey(
    PublicKey key, {
    KeyFormat format = KeyFormat.spki,
  }) async {
    policy.check(key.algorithm);
    final raw = key.bytes;
    return _guard<Uint8List>(() {
      switch (format) {
        case KeyFormat.raw:
          _checkPublic(key.algorithm, raw);
          return raw;
        case KeyFormat.spki:
          return _spki(key.algorithm, raw);
        case KeyFormat.pkcs1:
          if (!_isRsa(key.algorithm)) {
            throw KeyInvalid('PKCS#1 holds RSA keys, not ${key.algorithm}');
          }
          rsaPublicKeyFromPkcs1(raw);
          return raw;
        case KeyFormat.pkcs8:
        case KeyFormat.encryptedPkcs8:
        case KeyFormat.sec1:
          throw ArgumentError('${format.name} holds private keys');
      }
    });
  }

  @override
  Future<PublicKey> decodePublicKey(
    Uint8List data, {
    KeyFormat format = KeyFormat.spki,
    AlgorithmInfo? algorithm,
  }) async {
    if (algorithm != null) policy.check(algorithm);
    final key = _guard(() {
      switch (format) {
        case KeyFormat.raw:
          if (algorithm == null) {
            throw ArgumentError('a raw key needs its algorithm');
          }
          _checkPublic(algorithm, data);
          return PublicKey(algorithm, data);
        case KeyFormat.spki:
          return _fromKeyPublic(
            KeyFormats.decodePublicKey(data),
            algorithm,
            'the SubjectPublicKeyInfo',
          );
        case KeyFormat.pkcs1:
          return _fromKeyPublic(
            rsaPublicKeyFromPkcs1(data),
            algorithm,
            'the PKCS#1 key',
          );
        case KeyFormat.pkcs8:
        case KeyFormat.encryptedPkcs8:
        case KeyFormat.sec1:
          throw ArgumentError('${format.name} holds private keys');
      }
    });
    policy.check(key.algorithm);
    return key;
  }

  // ------------------------------------------------------------ private

  @override
  Future<Uint8List> encodePrivateKey(
    PrivateKey key, {
    KeyFormat format = KeyFormat.pkcs8,
    String? password,
    int iterations = 600000,
  }) async {
    policy.check(key.algorithm);
    if (format == KeyFormat.encryptedPkcs8) _checkPasswordFormat();
    final raw = key.bytes;
    try {
      return _guard<Uint8List>(() {
        switch (format) {
          case KeyFormat.raw:
            _checkPrivate(key.algorithm, raw);
            return Uint8List.fromList(raw);
          case KeyFormat.pkcs8:
            return KeyFormats.encodePrivateKey(_toKeyPrivate(key));
          case KeyFormat.encryptedPkcs8:
            if (password == null || password.isEmpty) {
              throw ArgumentError('an encrypted PKCS#8 needs a password');
            }
            return KeyFormats.encryptPrivateKey(
              _toKeyPrivate(key),
              password,
              iterations: iterations,
            );
          case KeyFormat.sec1:
            final k = _toKeyPrivate(key);
            if (k is! EcPrivateKey) {
              throw KeyInvalid('SEC 1 holds EC keys, not ${key.algorithm}');
            }
            return ecPrivateKeyToSec1(k.curve, k.d);
          case KeyFormat.pkcs1:
            if (!_isRsa(key.algorithm)) {
              throw KeyInvalid('PKCS#1 holds RSA keys, not ${key.algorithm}');
            }
            rsaPrivateKeyFromPkcs1(raw);
            return Uint8List.fromList(raw);
          case KeyFormat.spki:
            throw ArgumentError('spki holds public keys');
        }
      });
    } finally {
      raw.fillRange(0, raw.length, 0);
    }
  }

  @override
  Future<PrivateKey> decodePrivateKey(
    Uint8List data, {
    KeyFormat format = KeyFormat.pkcs8,
    AlgorithmInfo? algorithm,
    String? password,
    PasswordKdfLimits limits = const PasswordKdfLimits(),
  }) async {
    if (algorithm != null) policy.check(algorithm);
    if (format == KeyFormat.encryptedPkcs8) _checkPasswordFormat();
    final key = _guard(() {
      switch (format) {
        case KeyFormat.raw:
          if (algorithm == null) {
            throw ArgumentError('a raw key needs its algorithm');
          }
          _checkPrivate(algorithm, data);
          return PrivateKey(algorithm, data);
        case KeyFormat.pkcs8:
          return _fromKeyPrivate(
            KeyFormats.decodePrivateKey(data),
            algorithm,
            'the PKCS#8 key',
          );
        case KeyFormat.encryptedPkcs8:
          if (password == null) {
            throw ArgumentError('an encrypted PKCS#8 needs a password');
          }
          return _fromKeyPrivate(
            KeyFormats.decryptPrivateKey(
              data,
              password,
              maxIterations: limits.maxIterations,
              maxScryptMemory: limits.maxMemoryKiB * 1024,
            ),
            algorithm,
            'the encrypted PKCS#8 key',
          );
        case KeyFormat.sec1:
          final (curve, d) = ecPrivateKeyFromSec1(data);
          return _fromKeyPrivate(
            EcPrivateKey(curve, d),
            algorithm,
            'the SEC 1 key',
          );
        case KeyFormat.pkcs1:
          return _fromKeyPrivate(
            rsaPrivateKeyFromPkcs1(data),
            algorithm,
            'the PKCS#1 key',
          );
        case KeyFormat.spki:
          throw ArgumentError('spki holds public keys');
      }
    });
    policy.check(key.algorithm);
    return key;
  }

  // ---------------------------------------------------------------- PEM

  @override
  Future<String> encodePublicKeyPem(PublicKey key) async =>
      Pem.encode('PUBLIC KEY', await encodePublicKey(key));

  @override
  Future<PublicKey> decodePublicKeyPem(
    String pem, {
    AlgorithmInfo? algorithm,
  }) async {
    final labels = _labels(pem);
    if (labels.contains('PUBLIC KEY')) {
      return decodePublicKey(_pem(pem, 'PUBLIC KEY'), algorithm: algorithm);
    }
    if (labels.contains('RSA PUBLIC KEY')) {
      return decodePublicKey(
        _pem(pem, 'RSA PUBLIC KEY'),
        format: KeyFormat.pkcs1,
        algorithm: algorithm,
      );
    }
    throw const KeyInvalid('no PEM public key (PUBLIC KEY, RSA PUBLIC KEY)');
  }

  @override
  Future<String> encodePrivateKeyPem(
    PrivateKey key, {
    String? password,
    int iterations = 600000,
  }) async {
    if (password == null) {
      return Pem.encode('PRIVATE KEY', await encodePrivateKey(key));
    }
    return Pem.encode(
      'ENCRYPTED PRIVATE KEY',
      await encodePrivateKey(
        key,
        format: KeyFormat.encryptedPkcs8,
        password: password,
        iterations: iterations,
      ),
    );
  }

  @override
  Future<PrivateKey> decodePrivateKeyPem(
    String pem, {
    AlgorithmInfo? algorithm,
    String? password,
    PasswordKdfLimits limits = const PasswordKdfLimits(),
  }) async {
    final labels = _labels(pem);
    if (labels.contains('ENCRYPTED PRIVATE KEY')) {
      if (password == null) {
        throw const KeyInvalid(
          'the PEM private key is encrypted: '
          'a password is needed',
        );
      }
      return decodePrivateKey(
        _pem(pem, 'ENCRYPTED PRIVATE KEY'),
        format: KeyFormat.encryptedPkcs8,
        algorithm: algorithm,
        password: password,
        limits: limits,
      );
    }
    for (final (label, format) in const [
      ('PRIVATE KEY', KeyFormat.pkcs8),
      ('EC PRIVATE KEY', KeyFormat.sec1),
      ('RSA PRIVATE KEY', KeyFormat.pkcs1),
    ]) {
      if (labels.contains(label)) {
        return decodePrivateKey(
          _pem(pem, label),
          format: format,
          algorithm: algorithm,
        );
      }
    }
    throw const KeyInvalid(
      'no PEM private key (PRIVATE KEY, ENCRYPTED '
      'PRIVATE KEY, EC PRIVATE KEY, RSA PRIVATE KEY)',
    );
  }

  // ------------------------------------------------------------ helpers

  /// Encrypted PKCS#8 is a format for exchange with other software:
  /// PBKDF2 and AES-CBC (or scrypt when reading), which the core keeps
  /// for compatibility only. Keys kept by the application itself belong in
  /// a key set (safe.dart), which uses Argon2id and an AEAD.
  void _checkPasswordFormat() => policy.check(Algorithms.pbkdf2HmacSha256);

  static List<String> _labels(String pem) => _guard(() => Pem.labels(pem));
  static Uint8List _pem(String pem, String label) =>
      _guard(() => Pem.decode(pem, label));

  /// Maps the errors of the encoder to the core errors.
  static T _guard<T>(T Function() f) {
    try {
      return f();
    } on KeyDecryptionException {
      throw const DecryptionFailed();
    } on KeyCurveUnsupportedException catch (e) {
      throw UnsupportedAlgorithm(e.message);
    } on KeyEncodingException catch (e) {
      throw KeyInvalid(e.message);
    }
  }

  /// SPKI of a core public key, checked by decoding it back.
  Uint8List _spki(AlgorithmInfo a, Uint8List raw) {
    final oid = _keyOid(a);
    if (oid == null) {
      throw UnsupportedAlgorithm(
        '$a keys have no standard SubjectPublicKeyInfo '
        'yet; use the raw format',
      );
    }
    final Uint8List? params;
    if (oid == _oidRsa) {
      params = Der.nullValue();
    } else if (oid == _oidEc) {
      params = Der.oid(_curveOfAlgorithm[a.id]!.oid);
    } else {
      params = null;
    }
    final spki = Der.sequence([
      Der.sequence([Der.oid(oid), if (params != null) params]),
      Der.bitString(raw),
    ]);
    final back = _fromKeyPublic(KeyFormats.decodePublicKey(spki), a, 'key');
    if (!_equal(back.bytes, raw)) {
      throw KeyInvalid('$a public key is not in its canonical form');
    }
    return spki;
  }

  /// Checks raw public key bytes of [a].
  void _checkPublic(AlgorithmInfo a, Uint8List raw) {
    if (_keyOid(a) != null) {
      _spki(a, raw);
      return;
    }
    final kem = _hybridKems[a.id];
    if (kem == null) throw UnsupportedAlgorithm('$a has no keys');
    // The parts are checked when the key is used (ML-KEM modulus check,
    // point on the curve); here only the length.
    if (raw.length != kem.encapsulationKeyLength) {
      throw KeyInvalid(
        '$a public key must be ${kem.encapsulationKeyLength} '
        'bytes',
      );
    }
  }

  /// Checks raw private key bytes of [a]: for algorithms with a standard
  /// format by building it (every check of the decoder), for the others by
  /// deriving the public key.
  void _checkPrivate(AlgorithmInfo a, Uint8List raw) {
    if (_keyOid(a) != null) {
      KeyFormats.decodePrivateKey(
        KeyFormats.encodePrivateKey(_toKeyPrivate(PrivateKey(a, raw))),
      );
      return;
    }
    final kem = _hybridKems[a.id];
    if (kem == null) throw UnsupportedAlgorithm('$a has no keys');
    try {
      kem.publicKey(raw);
    } on KemException catch (e) {
      throw KeyInvalid(e.message);
    }
  }

  PublicKey _fromKeyPublic(
    PublicKeyData k,
    AlgorithmInfo? wanted,
    String what,
  ) {
    switch (k) {
      case RsaPublicKey():
        final a = _choose(_candidates(_oidRsa, null), wanted, what);
        if (k.bits < 2048) {
          throw const KeyInvalid('RSA keys shorter than 2048 bits are refused');
        }
        return PublicKey(a, rsaPublicKeyToPkcs1(k));
      case EcPublicKey():
        final a = _choose(_candidates(_oidEc, k.curve), wanted, what);
        return PublicKey(a, k.point);
      case OkpPublicKey():
        return PublicKey(
          _choose(_candidates(k.algorithm.oid, null), wanted, what),
          k.bytes,
        );
      case MlDsaPublicKey():
        return PublicKey(
          _choose(_candidates(mlDsaOid(k.algorithm), null), wanted, what),
          k.bytes,
        );
      case MlKemPublicKey():
        return PublicKey(
          _choose(_candidates(mlKemOid(k.algorithm), null), wanted, what),
          k.bytes,
        );
      case CompositeMlDsaPublicKey():
        return PublicKey(
          _choose(_candidates(k.algorithm.oid, null), wanted, what),
          k.bytes,
        );
      default:
        throw UnsupportedAlgorithm('$what holds a key the core does not know');
    }
  }

  PrivateKey _fromKeyPrivate(
    PrivateKeyData k,
    AlgorithmInfo? wanted,
    String what,
  ) {
    switch (k) {
      case RsaPrivateKey():
        final a = _choose(_candidates(_oidRsa, null), wanted, what);
        if (k.bits < 2048) {
          throw const KeyInvalid('RSA keys shorter than 2048 bits are refused');
        }
        return PrivateKey(a, rsaPrivateKeyToPkcs1(k));
      case EcPrivateKey():
        final a = _choose(_candidates(_oidEc, k.curve), wanted, what);
        return PrivateKey(a, k.d);
      case OkpPrivateKey():
        return PrivateKey(
          _choose(_candidates(k.algorithm.oid, null), wanted, what),
          k.bytes,
        );
      case MlDsaPrivateKey():
        final a = _choose(
          _candidates(mlDsaOid(k.algorithm), null),
          wanted,
          what,
        );
        final seed = k.seed;
        if (seed == null) throw KeyInvalid(_noSeed(a));
        return PrivateKey(a, seed);
      case MlKemPrivateKey():
        final a = _choose(
          _candidates(mlKemOid(k.algorithm), null),
          wanted,
          what,
        );
        final seed = k.seed;
        if (seed == null) throw KeyInvalid(_noSeed(a));
        return PrivateKey(a, seed);
      case CompositeMlDsaPrivateKey():
        return PrivateKey(
          _choose(_candidates(k.algorithm.oid, null), wanted, what),
          k.bytes,
        );
      default:
        throw UnsupportedAlgorithm('$what holds a key the core does not know');
    }
  }

  static String _noSeed(AlgorithmInfo a) =>
      '$a private key stored without its seed (expanded form only); '
      'Castellum keeps $a keys as seeds (RFC 9881, RFC 9935)';

  /// The private key object of the encoder for a core key.
  PrivateKeyData _toKeyPrivate(PrivateKey key) {
    final a = key.algorithm;
    final raw = key.bytes;
    if (_isRsa(a)) {
      final k = rsaPrivateKeyFromPkcs1(raw);
      if (k.bits < 2048) {
        throw const KeyInvalid('RSA keys shorter than 2048 bits are refused');
      }
      return k;
    }
    final curve = _curveOfAlgorithm[a.id];
    if (curve != null) {
      if (raw.length != curve.scalarLength) {
        throw KeyInvalid('$a private key must be ${curve.scalarLength} bytes');
      }
      try {
        return EcPrivateKey(curve, raw);
      } on KeyEncodingException {
        throw const KeyInvalid('EC private key out of range');
      }
    }
    final oid = a.oid;
    if (oid == null) {
      throw UnsupportedAlgorithm(
        '$a keys have no standard private key '
        'format yet; use the raw format',
      );
    }
    if (OkpAlgorithm.forOid(oid) case final o?) {
      if (raw.length != o.privateKeyLength) {
        throw KeyInvalid('$a private key must be ${o.privateKeyLength} bytes');
      }
      return OkpPrivateKey(o, raw);
    }
    if (mlDsaForOid(oid) case final m?) {
      if (raw.length != 32) throw KeyInvalid('$a seed must be 32 bytes');
      return MlDsaPrivateKey.fromSeed(m, raw);
    }
    if (mlKemForOid(oid) case final m?) {
      if (raw.length != 64) throw KeyInvalid('$a seed must be 64 bytes');
      return MlKemPrivateKey.fromSeed(m, raw);
    }
    if (compositeForOid(oid) case final c?) {
      try {
        return CompositeMlDsaPrivateKey(c, raw)..publicKey;
      } on Object catch (e) {
        if (e is CastellumException) rethrow;
        throw KeyInvalid('invalid $a private key');
      }
    }
    throw UnsupportedAlgorithm('$a has no private key format');
  }
}
