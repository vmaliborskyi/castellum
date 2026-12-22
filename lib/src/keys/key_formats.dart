// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Standard encodings of the core's keys — RSA, EC (P-256, P-384, P-521),
/// X25519, X448, Ed25519, Ed448, ML-DSA, ML-KEM and Composite ML-DSA
/// (RFC 5280, RFC 5208/5958, RFC 5480, RFC 5915, RFC 8017, RFC 8410,
/// RFC 9881, RFC 9935, RFC 10073), written by us:
///
/// - public keys as **SubjectPublicKeyInfo**;
/// - private keys as **PKCS #8** `PrivateKeyInfo`, also encrypted with a
///   password (PBES2, RFC 8018: PBKDF2-HMAC-SHA-1/224/256/384/512 or
///   scrypt, AES-128/192/256-CBC; written with PBKDF2-HMAC-SHA-256 and
///   AES-256-CBC);
/// - **SEC 1** `ECPrivateKey` and **PKCS #1** keys (ec_keys.dart,
///   rsa_keys.dart);
/// - **PEM** text (RFC 7468).
///
/// Decoding is strict DER and checks the key itself (RSA consistency, EC
/// points on the curve, a public key stored with a private key belongs to
/// it). Only named curves are accepted. Every failure is a
/// [KeyEncodingException] ([KeyDecryptionException] for a wrong password
/// or damaged encrypted data).
library;

import 'dart:convert';
import 'dart:typed_data';

import '../cipher/cbc.dart';
import '../ec/curve.dart';
import '../foundation/os_random.dart';
import '../hash/hash.dart';
import '../hash/kdf.dart';
import '../hash/sha1.dart';
import '../hash/sha256.dart';
import '../hash/sha512.dart';
import '../kdf/scrypt.dart';
import '../primitives/eddsa.dart';
import '../primitives/ml_dsa.dart';
import '../primitives/ml_kem.dart';
import '../primitives/okp_keys.dart';
import '../primitives/pq_keys.dart';
import '../rsa/rsa.dart';
import 'der.dart';
import 'ec_keys.dart';
import 'key_types.dart';
import 'rsa_keys.dart';

export 'der.dart'
    show
        KeyEncodingException,
        KeyDecryptionException,
        KeyCurveUnsupportedException;
export 'key_types.dart';

const _oidRsa = '1.2.840.113549.1.1.1';
const _oidEc = '1.2.840.10045.2.1';
const _oidPbes2 = '1.2.840.113549.1.5.13';
const _oidPbkdf2 = '1.2.840.113549.1.5.12';
const _oidScrypt = '1.3.6.1.4.1.11591.4.11';

Never _bad(String m) => throw KeyEncodingException(m);

Uint8List _algorithmIdentifier(String oid, Uint8List? params) =>
    Der.sequence([Der.oid(oid), if (params != null) params]);

EcCurve _curveForOid(String oid) =>
    EcCurve.byOid(oid) ??
    (throw KeyCurveUnsupportedException('curve $oid is not supported'));

bool _same(List<int> a, List<int> b) {
  var d = a.length ^ b.length;
  for (var i = 0; i < a.length && i < b.length; i++) {
    d |= a[i] ^ b[i];
  }
  return d == 0;
}

// RFC 9881/9935: the seed form ([0] IMPLICIT OCTET STRING) when the seed
// is known, else the expanded key.
Uint8List _pqPrivate(Uint8List? seed, Uint8List expanded) => seed != null
    ? Uint8List.fromList([0x80, seed.length, ...seed])
    : Der.octetString(expanded);

(Uint8List?, Uint8List?) _pqDecode(
  Uint8List inner,
  int seedLength,
  int expandedLength,
) {
  final r = DerReader(inner);
  Uint8List? seed, expanded;
  switch (r.nextTag) {
    case 0x80:
      seed = r.implicitPrimitive(0);
    case tagOctetString:
      expanded = r.octetString();
    case tagSequence:
      final b = r.sequence();
      seed = b.octetString();
      expanded = b.octetString();
      b.expectEnd();
    default:
      _bad('unsupported private key form');
  }
  r.expectEnd();
  if (seed != null && seed.length != seedLength) _bad('seed of wrong length');
  if (expanded != null && expanded.length != expandedLength) {
    _bad('expanded key of wrong length');
  }
  return (seed, expanded);
}

OkpPublicKey _okpPublic(OkpAlgorithm a, Uint8List bytes) {
  if (bytes.length != a.publicKeyLength) {
    _bad('${a.name} public key of wrong length');
  }
  // EdDSA public keys must be canonical encodings of curve points; X25519
  // and X448 accept any string (RFC 7748).
  final valid = switch (a) {
    OkpAlgorithm.ed25519 => Ed25519.instance.isValidPublicKey(bytes),
    OkpAlgorithm.ed448 => Ed448.instance.isValidPublicKey(bytes),
    _ => true,
  };
  if (!valid) _bad('${a.name} public key is not a valid point');
  return OkpPublicKey(a, bytes);
}

/// Encoding and decoding of the core's keys; see the library
/// documentation.
abstract final class KeyFormats {
  // ---------------------------------------------------------------- SPKI

  /// SubjectPublicKeyInfo. EC points are uncompressed unless [compressed].
  static Uint8List encodePublicKey(
    PublicKeyData key, {
    bool compressed = false,
  }) {
    final (Uint8List alg, Uint8List bits) = switch (key) {
      RsaPublicKey k => (
        _algorithmIdentifier(_oidRsa, Der.nullValue()),
        rsaPublicKeyToPkcs1(k),
      ),
      EcPublicKey k => (
        _algorithmIdentifier(_oidEc, Der.oid(k.curve.oid)),
        compressed ? k.curve.compressPoint(k.point) : k.point,
      ),
      // RFC 8410, RFC 9881, RFC 9935, RFC 10073: parameters absent.
      OkpPublicKey k => (_algorithmIdentifier(k.algorithm.oid, null), k.bytes),
      MlDsaPublicKey k => (
        _algorithmIdentifier(mlDsaOid(k.algorithm), null),
        k.bytes,
      ),
      MlKemPublicKey k => (
        _algorithmIdentifier(mlKemOid(k.algorithm), null),
        k.bytes,
      ),
      CompositeMlDsaPublicKey k => (
        _algorithmIdentifier(k.algorithm.oid, null),
        k.bytes,
      ),
      _ => throw ArgumentError('unsupported key type ${key.runtimeType}'),
    };
    return Der.sequence([alg, Der.bitString(bits)]);
  }

  /// Decodes a SubjectPublicKeyInfo.
  static PublicKeyData decodePublicKey(Uint8List spki) {
    final top = DerReader(spki);
    final seq = top.sequence();
    top.expectEnd();
    final alg = seq.sequence();
    final oid = alg.oid();
    final PublicKeyData key;
    if (oid == _oidRsa) {
      // RFC 3279: the parameters MUST be NULL.
      alg.nullValue();
      alg.expectEnd();
      key = rsaPublicKeyFromPkcs1(seq.bitString());
    } else if (oid == _oidEc) {
      if (alg.nextTag != tagOid) _bad('EC parameters must be a named curve');
      final c = _curveForOid(alg.oid());
      alg.expectEnd();
      key = EcPublicKey(c, seq.bitString());
    } else if (OkpAlgorithm.forOid(oid) case final okp?) {
      alg.expectEnd(); // RFC 8410: parameters MUST be absent
      key = _okpPublic(okp, seq.bitString());
    } else if (mlDsaForOid(oid) case final a?) {
      alg.expectEnd();
      final raw = seq.bitString();
      if (raw.length != a.publicKeyLength) _bad('${a.name} public key length');
      key = MlDsaPublicKey(a, raw);
    } else if (mlKemForOid(oid) case final a?) {
      alg.expectEnd();
      try {
        key = MlKemPublicKey(a, seq.bitString());
      } on MlKemException catch (e) {
        _bad(e.message);
      }
    } else if (compositeForOid(oid) case final a?) {
      alg.expectEnd();
      key = CompositeMlDsaPublicKey(a, seq.bitString());
    } else {
      _bad('unsupported public key algorithm $oid');
    }
    seq.expectEnd();
    return key;
  }

  // -------------------------------------------------------------- PKCS#8

  /// PKCS #8 PrivateKeyInfo (version 0). EC keys carry the curve in the
  /// algorithm identifier and the public key inside, as OpenSSL and
  /// WebCrypto write them.
  static Uint8List encodePrivateKey(PrivateKeyData key) {
    final (Uint8List alg, Uint8List inner) = switch (key) {
      RsaPrivateKey k => (
        _algorithmIdentifier(_oidRsa, Der.nullValue()),
        rsaPrivateKeyToPkcs1(k),
      ),
      EcPrivateKey k => (
        _algorithmIdentifier(_oidEc, Der.oid(k.curve.oid)),
        ecPrivateKeyToSec1(k.curve, k.d, includeParameters: false),
      ),
      // RFC 8410: CurvePrivateKey ::= OCTET STRING inside privateKey.
      OkpPrivateKey k => (
        _algorithmIdentifier(k.algorithm.oid, null),
        Der.octetString(k.bytes),
      ),
      MlDsaPrivateKey k => (
        _algorithmIdentifier(mlDsaOid(k.algorithm), null),
        _pqPrivate(k.seed, k.expanded),
      ),
      MlKemPrivateKey k => (
        _algorithmIdentifier(mlKemOid(k.algorithm), null),
        _pqPrivate(k.seed, k.expanded),
      ),
      CompositeMlDsaPrivateKey k => (
        _algorithmIdentifier(k.algorithm.oid, null),
        k.bytes,
      ),
      _ => throw ArgumentError('unsupported key type ${key.runtimeType}'),
    };
    return Der.sequence([Der.smallInteger(0), alg, Der.octetString(inner)]);
  }

  /// Decodes a PKCS #8 PrivateKeyInfo (version 0, or version 1 of RFC 5958
  /// — the optional attributes are checked for form and ignored; a public
  /// key there must be the one of the private key).
  static PrivateKeyData decodePrivateKey(Uint8List pkcs8) {
    final top = DerReader(pkcs8);
    final s = top.sequence();
    top.expectEnd();
    final version = s.integer();
    if (version != BigInt.zero && version != BigInt.one) {
      _bad('unsupported PKCS#8 version');
    }
    final alg = s.sequence();
    final oid = alg.oid();
    final inner = s.octetString();
    final PrivateKeyData key;
    if (oid == _oidRsa) {
      alg.nullValue();
      alg.expectEnd();
      key = rsaPrivateKeyFromPkcs1(inner);
    } else if (oid == _oidEc) {
      if (alg.nextTag != tagOid) _bad('EC parameters must be a named curve');
      final c = _curveForOid(alg.oid());
      alg.expectEnd();
      final (curve, d) = ecPrivateKeyFromSec1(inner, curve: c);
      key = EcPrivateKey(curve, d);
    } else if (OkpAlgorithm.forOid(oid) case final okp?) {
      alg.expectEnd();
      final r = DerReader(inner);
      final raw = r.octetString();
      r.expectEnd();
      if (raw.length != okp.privateKeyLength) {
        _bad('${okp.name} private key of wrong length');
      }
      key = OkpPrivateKey(okp, raw);
    } else if (mlDsaForOid(oid) case final a?) {
      alg.expectEnd();
      final (seed, expanded) = _pqDecode(inner, 32, a.privateKeyLength);
      if (seed != null &&
          expanded != null &&
          !_same(a.keyPairFromSeed(seed).$2, expanded)) {
        _bad('ML-DSA seed and expanded key do not match');
      }
      if (seed == null) {
        try {
          a.publicKeyFromPrivateKey(expanded!);
        } on MlDsaException catch (e) {
          _bad(e.message);
        }
      }
      key = seed != null
          ? MlDsaPrivateKey.fromSeed(a, seed)
          : MlDsaPrivateKey.fromExpanded(a, expanded!);
    } else if (mlKemForOid(oid) case final a?) {
      alg.expectEnd();
      final (seed, expanded) = _pqDecode(inner, 64, a.decapsulationKeyLength);
      if (seed != null &&
          expanded != null &&
          !_same(a.keyPairFromSeed(seed).$2, expanded)) {
        _bad('ML-KEM seed and expanded key do not match');
      }
      if (seed == null) {
        try {
          a.checkDecapsulationKey(expanded!);
        } on MlKemException catch (e) {
          _bad(e.message);
        }
      }
      key = seed != null
          ? MlKemPrivateKey.fromSeed(a, seed)
          : MlKemPrivateKey.fromExpanded(a, expanded!);
    } else if (compositeForOid(oid) case final a?) {
      alg.expectEnd();
      key = CompositeMlDsaPrivateKey(a, inner);
    } else {
      _bad('unsupported private key algorithm $oid');
    }
    if (s.nextTag == 0xa0) s.explicit(0); // attributes
    if (s.nextTag == 0x81) {
      if (version != BigInt.one) _bad('public key in a version 0 PKCS#8');
      final pub = s.implicitPrimitive(1);
      // RFC 5958: the public key is a BIT STRING; it must be the whole
      // public key of this private key, every byte compared.
      if (pub.isEmpty || pub[0] != 0) _bad('invalid public key in PKCS#8');
      final Uint8List? derived = switch (key) {
        OkpPrivateKey k => k.publicKey.bytes,
        MlDsaPrivateKey k => k.publicKey.bytes,
        MlKemPrivateKey k => k.publicKey.bytes,
        CompositeMlDsaPrivateKey k => k.publicKey.bytes,
        _ => null,
      };
      // RSA and EC keys carry their public part inside (PKCS #1, SEC 1),
      // where it is checked; the field is not compared for them.
      if (derived != null && !_same(Uint8List.sublistView(pub, 1), derived)) {
        _bad('public key does not belong to the private key');
      }
    }
    s.expectEnd();
    return key;
  }

  /// SEC 1 "EC PRIVATE KEY" → PKCS #8 "PRIVATE KEY".
  static Uint8List sec1ToPkcs8(Uint8List sec1) {
    final (c, d) = ecPrivateKeyFromSec1(sec1);
    return encodePrivateKey(EcPrivateKey(c, d));
  }

  /// PKCS #8 → SEC 1 (with the curve and the public key).
  static Uint8List pkcs8ToSec1(Uint8List pkcs8) {
    final key = decodePrivateKey(pkcs8);
    if (key is! EcPrivateKey) _bad('not an EC private key');
    return ecPrivateKeyToSec1(key.curve, key.d);
  }

  // ----------------------------------------------------- encrypted PKCS#8

  /// PKCS #8 EncryptedPrivateKeyInfo with PBES2: PBKDF2-HMAC-SHA-256 with
  /// [iterations] (default 600,000, OWASP 2023) and AES-256-CBC, which
  /// OpenSSL, Java and .NET read.
  static Uint8List encryptPrivateKey(
    PrivateKeyData key,
    String password, {
    int iterations = 600000,
    RandomBytes? random,
  }) {
    if (iterations < 1) throw ArgumentError.value(iterations, 'iterations');
    final rnd = random ?? OsRandom.instance;
    final salt = rnd.nextBytes(16);
    final iv = rnd.nextBytes(16);
    final pw = Uint8List.fromList(utf8.encode(password));
    final k = pbkdf2(Sha256.sha256, pw, salt, iterations, 32);
    final plain = encodePrivateKey(key);
    final enc = aesCbcEncrypt(k, iv, plain);
    k.fillRange(0, k.length, 0);
    pw.fillRange(0, pw.length, 0);
    plain.fillRange(0, plain.length, 0);
    final kdf = _algorithmIdentifier(
      _oidPbkdf2,
      Der.sequence([
        Der.octetString(salt),
        Der.smallInteger(iterations),
        _algorithmIdentifier('1.2.840.113549.2.9', Der.nullValue()),
      ]),
    );
    final scheme = _algorithmIdentifier(
      '2.16.840.1.101.3.4.1.42',
      Der.octetString(iv),
    );
    return Der.sequence([
      _algorithmIdentifier(_oidPbes2, Der.sequence([kdf, scheme])),
      Der.octetString(enc),
    ]);
  }

  /// Decrypts a PKCS #8 EncryptedPrivateKeyInfo protected with PBES2. A
  /// wrong password and damaged data give the same
  /// [KeyDecryptionException]. Work factors above [maxIterations]
  /// (PBKDF2), [maxScryptN], scrypt memory (128 · N · r bytes) above
  /// [maxScryptMemory] or p above 16 are refused: the parameters are not
  /// authenticated, so a hostile file must not make the caller compute for
  /// hours or allocate gigabytes.
  static PrivateKeyData decryptPrivateKey(
    Uint8List der,
    String password, {
    int maxIterations = 10000000,
    int maxScryptN = 1 << 20,
    int maxScryptMemory = 1 << 30,
  }) {
    final top = DerReader(der);
    final s = top.sequence();
    top.expectEnd();
    final alg = s.sequence();
    if (alg.oid() != _oidPbes2) _bad('only PBES2 is supported');
    final params = alg.sequence();
    alg.expectEnd();
    final data = s.octetString();
    s.expectEnd();

    final kdf = params.sequence();
    final kdfOid = kdf.oid();
    final kdfParams = kdf.sequence();
    kdf.expectEnd();
    final enc = params.sequence();
    final encOid = enc.oid();
    final iv = enc.octetString();
    enc.expectEnd();
    params.expectEnd();
    final keyLength = switch (encOid) {
      '2.16.840.1.101.3.4.1.2' => 16, // aes128-CBC
      '2.16.840.1.101.3.4.1.22' => 24, // aes192-CBC
      '2.16.840.1.101.3.4.1.42' => 32, // aes256-CBC
      _ => _bad('unsupported encryption scheme $encOid'),
    };
    if (iv.length != 16) _bad('AES-CBC IV must be 16 bytes');

    final pw = Uint8List.fromList(utf8.encode(password));
    late final Uint8List k;
    try {
      if (kdfOid == _oidPbkdf2) {
        final salt = kdfParams.octetString();
        final iterations = kdfParams.smallInteger();
        if (iterations < 1 || iterations > maxIterations) {
          _bad('PBKDF2 iteration count out of range');
        }
        if (kdfParams.nextTag == tagInteger &&
            kdfParams.smallInteger() != keyLength) {
          _bad('PBKDF2 key length does not match the cipher');
        }
        Hash digest = Sha1.sha1;
        if (!kdfParams.isEmpty) {
          final prf = kdfParams.sequence();
          digest = switch (prf.oid()) {
            '1.2.840.113549.2.7' => Sha1.sha1,
            '1.2.840.113549.2.8' => Sha256.sha224,
            '1.2.840.113549.2.9' => Sha256.sha256,
            '1.2.840.113549.2.10' => Sha512.sha384,
            '1.2.840.113549.2.11' => Sha512.sha512,
            final o => _bad('unsupported PBKDF2 PRF $o'),
          };
          if (!prf.isEmpty) prf.nullValue();
          prf.expectEnd();
        }
        kdfParams.expectEnd();
        k = pbkdf2(digest, pw, salt, iterations, keyLength);
      } else if (kdfOid == _oidScrypt) {
        final salt = kdfParams.octetString();
        final n = kdfParams.smallInteger();
        final r = kdfParams.smallInteger(max: 1024);
        final p = kdfParams.smallInteger(max: 1024);
        if (kdfParams.nextTag == tagInteger &&
            kdfParams.smallInteger() != keyLength) {
          _bad('scrypt key length does not match the cipher');
        }
        kdfParams.expectEnd();
        if (n < 2 ||
            n > maxScryptN ||
            n & (n - 1) != 0 ||
            r < 1 ||
            p < 1 ||
            p > 16 ||
            128 * n * r > maxScryptMemory) {
          _bad('scrypt parameters out of range');
        }
        k = scrypt(pw, salt, n: n, r: r, p: p, length: keyLength);
      } else {
        _bad('unsupported key derivation $kdfOid');
      }
    } finally {
      pw.fillRange(0, pw.length, 0);
    }
    try {
      final plain = aesCbcDecrypt(k, iv, data);
      try {
        return decodePrivateKey(plain);
      } finally {
        plain.fillRange(0, plain.length, 0);
      }
    } on Object {
      throw KeyDecryptionException(
        'decryption failed (wrong password or damaged data)',
      );
    } finally {
      k.fillRange(0, k.length, 0);
    }
  }
}

/// PEM text (RFC 7468): base64 of DER between
/// `-----BEGIN label-----` and `-----END label-----`.
abstract final class Pem {
  /// Encodes [der] with [label], 64 characters per line, LF line ends.
  static String encode(String label, Uint8List der) {
    final b64 = base64.encode(der);
    final lines = [
      for (var i = 0; i < b64.length; i += 64)
        b64.substring(i, i + 64 > b64.length ? b64.length : i + 64),
    ];
    return '-----BEGIN $label-----\n${lines.join('\n')}\n-----END $label-----\n';
  }

  /// Decodes the first PEM block with [label] in [text] (other text is
  /// ignored; CRLF is accepted).
  static Uint8List decode(String text, String label) {
    final begin = '-----BEGIN $label-----';
    final end = '-----END $label-----';
    final s = text.indexOf(begin);
    if (s < 0) _bad('no PEM block "$label"');
    final e = text.indexOf(end, s + begin.length);
    if (e < 0) _bad('PEM block "$label" not terminated');
    final body = text.substring(s + begin.length, e);
    if (body.contains(':')) _bad('encrypted PEM headers are not supported');
    final compact = body.replaceAll(RegExp(r'\s'), '');
    try {
      return base64.decode(compact);
    } on FormatException {
      _bad('invalid base64 in PEM');
    }
  }

  /// The labels of all PEM blocks in [text], in order.
  static List<String> labels(String text) => [
    for (final m in RegExp(r'-----BEGIN ([A-Z0-9 ]+)-----').allMatches(text))
      m.group(1)!,
  ];
}
