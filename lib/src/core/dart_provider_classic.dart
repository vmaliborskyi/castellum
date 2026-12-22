// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Classical public-key algorithms of the Dart provider, for compatibility
/// with existing systems: X25519, X448, ECDH, ECDSA,
/// RSA-PSS, RSA-OAEP. Key formats:
/// - X25519 / X448: raw RFC 7748 keys;
/// - EC: public key = uncompressed SEC 1 point, private key = the scalar
///   d, big-endian, of the field length;
/// - RSA: PKCS#1 RSAPublicKey / RSAPrivateKey (DER).
/// ECDSA signatures are r || s of fixed length (IEEE P1363), as WebCrypto
/// and JOSE; convert DER signatures with [ecdsaDerToRaw] / [ecdsaRawToDer].
library src.core.dart_provider_classic;

import 'dart:typed_data';

import '../keys/der.dart';
import '../keys/rsa_keys.dart';
import '../rsa/rsa.dart';
import '../rsa/schemes.dart';
import '../ec/curve.dart';
import '../ec/ecdsa.dart';
import '../hash/hash.dart';
import '../hash/sha256.dart';
import '../hash/sha512.dart';
import '../primitives/xdh.dart';
import '../safe/errors.dart';

import 'algorithm.dart';
import 'catalog.dart';
import 'contracts.dart';
import 'keys.dart';

/// The classical factories, merged into the Dart provider.
final Map<String, CryptoAlgorithm Function()> classicFactories = {
  'X25519': () => _Xdh(Algorithms.x25519, X25519.instance, 32),
  'X448': () => _Xdh(Algorithms.x448, X448.instance, 56),
  'ECDH-P256': () => _Ecdh(Algorithms.ecdhP256, EcCurve.p256),
  'ECDH-P384': () => _Ecdh(Algorithms.ecdhP384, EcCurve.p384),
  'ECDH-P521': () => _Ecdh(Algorithms.ecdhP521, EcCurve.p521),
  'ECDSA-P256-SHA256': () =>
      _Ecdsa(Algorithms.ecdsaP256Sha256, EcCurve.p256, Sha256.sha256),
  'ECDSA-P384-SHA384': () =>
      _Ecdsa(Algorithms.ecdsaP384Sha384, EcCurve.p384, Sha512.sha384),
  'ECDSA-P521-SHA512': () =>
      _Ecdsa(Algorithms.ecdsaP521Sha512, EcCurve.p521, Sha512.sha512),
  'RSA-PSS-SHA256': () => _RsaPss(),
  'RSA-OAEP-SHA256': () => _RsaOaep(),
};

final class _Xdh implements KeyAgreementAlgorithm {
  @override
  final AlgorithmInfo info;
  final dynamic _x; // X25519 or X448
  final int _len;
  _Xdh(this.info, this._x, this._len);

  @override
  int get publicKeyLength => _len;
  @override
  int get sharedSecretLength => _len;

  @override
  Future<KeyPair> generateKeyPair() async {
    final sk = _x.generatePrivateKey() as Uint8List;
    return KeyPair(
      PublicKey(info, _x.publicKey(sk) as Uint8List),
      PrivateKey(info, sk),
    );
  }

  @override
  Future<PublicKey> publicKeyOf(PrivateKey privateKey) async =>
      PublicKey(info, _x.publicKey(privateKey.bytes) as Uint8List);

  @override
  Future<Uint8List> agree(PrivateKey privateKey, PublicKey peer) async {
    try {
      return _x.sharedSecret(privateKey.bytes, peer.bytes) as Uint8List;
    } on XdhException catch (e) {
      throw KeyInvalid(e.message);
    }
  }
}

final class _Ecdh implements KeyAgreementAlgorithm {
  @override
  final AlgorithmInfo info;
  final EcCurve _c;
  _Ecdh(this.info, this._c);

  @override
  int get publicKeyLength => _c.pointLength;
  @override
  int get sharedSecretLength => _c.fieldLength;

  @override
  Future<KeyPair> generateKeyPair() async => _ecKeyPair(info, _c);

  @override
  Future<PublicKey> publicKeyOf(PrivateKey privateKey) async =>
      PublicKey(info, _c.publicKey(_ecScalar(_c, privateKey.bytes)));

  @override
  Future<Uint8List> agree(PrivateKey privateKey, PublicKey peer) async {
    final d = _ecScalar(_c, privateKey.bytes);
    final q = _ecPoint(_c, peer.bytes);
    try {
      return _c.ecdh(d, q);
    } on EcException {
      throw const KeyInvalid('invalid ECDH peer key');
    }
  }
}

KeyPair _ecKeyPair(AlgorithmInfo info, EcCurve c) {
  final d = c.generatePrivateKey();
  return KeyPair(PublicKey(info, c.publicKey(d)), PrivateKey(info, d));
}

Uint8List _ecScalar(EcCurve c, Uint8List bytes) {
  if (bytes.length != c.scalarLength) {
    throw KeyInvalid('EC private key must be ${c.scalarLength} bytes');
  }
  try {
    return c.checkPrivateKey(bytes);
  } on EcException {
    throw const KeyInvalid('EC private key out of range');
  }
}

Uint8List _ecPoint(EcCurve c, Uint8List bytes) {
  if (bytes.length != c.pointLength || bytes[0] != 4) {
    throw const KeyInvalid('EC public key must be an uncompressed point');
  }
  try {
    return c.validatePoint(bytes);
  } on EcException {
    throw const KeyInvalid('EC public key is not on the curve');
  }
}

/// DER ECDSA-Sig-Value → r || s of [length] bytes each. Throws
/// [ArgumentError] for anything but strict DER.
Uint8List ecdsaDerToRaw(Uint8List der, int length) =>
    ecdsaFromDer(der, length) ??
    (throw ArgumentError('not a strict DER ECDSA signature'));

/// r || s → DER ECDSA-Sig-Value.
Uint8List ecdsaRawToDer(Uint8List raw) {
  if (raw.length.isOdd) throw ArgumentError('odd signature length');
  return ecdsaToDer(raw);
}

final class _Ecdsa implements SignatureAlgorithm {
  @override
  final AlgorithmInfo info;
  final Ecdsa _e;
  _Ecdsa(this.info, EcCurve c, Hash h) : _e = Ecdsa(c, h);

  @override
  Future<KeyPair> generateKeyPair() async => _ecKeyPair(info, _e.curve);

  @override
  Future<PublicKey> publicKeyOf(PrivateKey privateKey) async => PublicKey(
    info,
    _e.curve.publicKey(_ecScalar(_e.curve, privateKey.bytes)),
  );

  /// Hedged RFC 6979 nonces (see ec/ecdsa.dart).
  @override
  Future<Uint8List> sign(
    PrivateKey privateKey,
    Uint8List message, {
    Uint8List? context,
  }) async {
    if (context != null && context.isNotEmpty) {
      throw ArgumentError('ECDSA has no context');
    }
    return _e.sign(_ecScalar(_e.curve, privateKey.bytes), message);
  }

  @override
  Future<bool> verify(
    PublicKey publicKey,
    Uint8List message,
    Uint8List signature, {
    Uint8List? context,
  }) async {
    if (context != null && context.isNotEmpty) return false;
    final q = _ecPoint(_e.curve, publicKey.bytes);
    return _e.verify(q, message, signature);
  }
}

const _rsaBits = 3072;

KeyPair _rsaPair(AlgorithmInfo info) {
  final k = generateRsaKey(_rsaBits);
  return KeyPair(
    PublicKey(info, rsaPublicKeyToPkcs1(k.publicKey)),
    PrivateKey(info, rsaPrivateKeyToPkcs1(k)),
  );
}

RsaPrivateKey _rsaPrivate(Uint8List der) {
  try {
    final k = rsaPrivateKeyFromPkcs1(der);
    if (k.bits < 2048) {
      throw const KeyInvalid('RSA keys shorter than 2048 bits are refused');
    }
    return k;
  } on KeyEncodingException catch (e) {
    throw KeyInvalid(e.message);
  }
}

RsaPublicKey _rsaPublic(Uint8List der) {
  try {
    final k = rsaPublicKeyFromPkcs1(der);
    if (k.bits < 2048) {
      throw const KeyInvalid('RSA keys shorter than 2048 bits are refused');
    }
    return k;
  } on KeyEncodingException catch (e) {
    throw KeyInvalid(e.message);
  }
}

Uint8List _rsaPublicOf(Uint8List sk) =>
    rsaPublicKeyToPkcs1(_rsaPrivate(sk).publicKey);

/// RSASSA-PSS with SHA-256, MGF1-SHA-256 and a 32-byte salt.
final class _RsaPss implements SignatureAlgorithm {
  @override
  AlgorithmInfo get info => Algorithms.rsaPssSha256;

  static final _pss = RsaPss(Sha256.sha256);

  @override
  Future<KeyPair> generateKeyPair() async => _rsaPair(info);

  @override
  Future<PublicKey> publicKeyOf(PrivateKey privateKey) async =>
      PublicKey(info, _rsaPublicOf(privateKey.bytes));

  @override
  Future<Uint8List> sign(
    PrivateKey privateKey,
    Uint8List message, {
    Uint8List? context,
  }) async {
    if (context != null && context.isNotEmpty) {
      throw ArgumentError('RSA-PSS has no context');
    }
    return _pss.sign(_rsaPrivate(privateKey.bytes), message);
  }

  @override
  Future<bool> verify(
    PublicKey publicKey,
    Uint8List message,
    Uint8List signature, {
    Uint8List? context,
  }) async {
    if (context != null && context.isNotEmpty) return false;
    return _pss.verify(_rsaPublic(publicKey.bytes), message, signature);
  }
}

/// RSAES-OAEP with SHA-256 and MGF1-SHA-256.
final class _RsaOaep implements PublicKeyEncryptionAlgorithm {
  @override
  AlgorithmInfo get info => Algorithms.rsaOaepSha256;

  static final _oaep = RsaOaep(Sha256.sha256);

  @override
  Future<KeyPair> generateKeyPair() async => _rsaPair(info);

  @override
  Future<PublicKey> publicKeyOf(PrivateKey privateKey) async =>
      PublicKey(info, _rsaPublicOf(privateKey.bytes));

  @override
  Future<Uint8List> encrypt(
    PublicKey publicKey,
    Uint8List plaintext, {
    Uint8List? label,
  }) async {
    try {
      return _oaep.encrypt(
        _rsaPublic(publicKey.bytes),
        plaintext,
        label: label ?? const [],
      );
    } on RsaException catch (e) {
      throw ArgumentError(e.message);
    }
  }

  @override
  Future<Uint8List> decrypt(
    PrivateKey privateKey,
    Uint8List ciphertext, {
    Uint8List? label,
  }) async {
    try {
      return _oaep.decrypt(
        _rsaPrivate(privateKey.bytes),
        ciphertext,
        label: label ?? const [],
      );
    } on RsaException {
      throw const DecryptionFailed();
    }
  }
}
