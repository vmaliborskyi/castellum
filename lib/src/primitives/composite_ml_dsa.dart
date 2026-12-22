// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Composite ML-DSA (RFC 10073): ML-DSA together with a traditional
/// signature (Ed25519, Ed448, ECDSA or RSA) over
/// M' = Prefix || Label || len(ctx) || ctx || PH(M). Both signatures must
/// verify. All 18 composite algorithms of RFC 10073 are provided.
///
/// The safe API's default signature is MLDSA65-Ed25519-SHA512.
library src.primitives.composite_ml_dsa;

import 'dart:convert';
import 'dart:typed_data';

import '../hash/hash.dart';
import '../hash/sha256.dart' as h;
import '../hash/sha3.dart';
import '../hash/sha512.dart' as h;

import '../keys/der.dart';
import '../foundation/os_random.dart';
import '../ec/curve.dart';
import '../ec/ecdsa.dart';
import '../keys/ec_keys.dart';
import '../keys/rsa_keys.dart';
import '../rsa/rsa.dart';
import '../rsa/schemes.dart';
import 'eddsa.dart';
import 'ml_dsa.dart';

final _prefix = ascii.encode('CompositeAlgorithmSignatures2025');

/// A malformed composite key or an invalid context.
class CompositeException implements Exception {
  final String message;
  CompositeException(this.message);
  @override
  String toString() => 'CompositeException: $message';
}

abstract class _Trad {
  (Uint8List pk, Uint8List sk) generate(RandomBytes random);
  Uint8List publicKeyOf(Uint8List sk);
  Uint8List sign(Uint8List sk, Uint8List m, RandomBytes random);
  bool verify(Uint8List pk, Uint8List m, Uint8List sig);
}

class _EdTrad extends _Trad {
  final bool ed448;
  _EdTrad(this.ed448);
  int get _len => ed448 ? 57 : 32;
  @override
  (Uint8List, Uint8List) generate(RandomBytes random) {
    final sk = random.nextBytes(_len);
    return (publicKeyOf(sk), sk);
  }

  @override
  Uint8List publicKeyOf(Uint8List sk) =>
      ed448 ? Ed448.instance.publicKey(sk) : Ed25519.instance.publicKey(sk);
  @override
  Uint8List sign(Uint8List sk, Uint8List m, RandomBytes random) =>
      ed448 ? Ed448.instance.sign(sk, m) : Ed25519.instance.sign(sk, m);
  @override
  bool verify(Uint8List pk, Uint8List m, Uint8List sig) => ed448
      ? Ed448.instance.verify(pk, m, sig)
      : Ed25519.instance.verify(pk, m, sig);
}

class _EcdsaTrad extends _Trad {
  final Ecdsa _e;
  _EcdsaTrad(EcCurve curve, Hash hash) : _e = Ecdsa(curve, hash);

  EcCurve get _c => _e.curve;

  // The traditional private key is a SEC 1 ECPrivateKey with the curve and
  // without the public key (RFC 10073, 4.2).
  @override
  (Uint8List, Uint8List) generate(RandomBytes random) {
    final d = _c.generatePrivateKey(random: random);
    final sk = ecPrivateKeyToSec1(_c, d, includePublicKey: false);
    return (_c.publicKey(d), sk);
  }

  Uint8List _d(Uint8List sk) {
    try {
      return ecPrivateKeyFromSec1(sk, curve: _c).$2;
    } on KeyEncodingException catch (e) {
      throw CompositeException(e.message);
    }
  }

  @override
  Uint8List publicKeyOf(Uint8List sk) => _c.publicKey(_d(sk));

  /// DER ECDSA-Sig-Value, hedged RFC 6979 nonce from [random].
  @override
  Uint8List sign(Uint8List sk, Uint8List m, RandomBytes random) =>
      ecdsaToDer(_e.sign(_d(sk), m, random: random));

  @override
  bool verify(Uint8List pk, Uint8List m, Uint8List sig) {
    if (pk.length != _c.pointLength || pk[0] != 4) return false;
    final rs = ecdsaFromDer(sig, _c.scalarLength);
    return rs != null && _e.verify(pk, m, rs);
  }
}

class _RsaTrad extends _Trad {
  final int bits;
  final bool pss;
  final Hash hash;
  _RsaTrad(this.bits, this.pss, this.hash);

  late final RsaPss _pss = RsaPss(hash);
  late final RsaPkcs1v15Verifier _v15 = RsaPkcs1v15Verifier(hash);

  static Never _verifyOnly() => throw UnsupportedError(
    'RSA PKCS #1 v1.5 composites are verification only: '
    'PKCS #1 v1.5 signing is not offered',
  );

  @override
  (Uint8List, Uint8List) generate(RandomBytes random) {
    if (!pss) _verifyOnly();
    final k = generateRsaKey(bits, random: random);
    return (rsaPublicKeyToPkcs1(k.publicKey), rsaPrivateKeyToPkcs1(k));
  }

  RsaPrivateKey _sk(Uint8List sk) {
    try {
      final k = rsaPrivateKeyFromPkcs1(sk);
      if (k.bits != bits) {
        throw CompositeException('RSA key must be $bits bits');
      }
      return k;
    } on KeyEncodingException catch (e) {
      throw CompositeException(e.message);
    }
  }

  @override
  Uint8List publicKeyOf(Uint8List sk) => rsaPublicKeyToPkcs1(_sk(sk).publicKey);

  /// RSASSA-PSS with MGF1 of the same hash and a salt of the hash length.
  @override
  Uint8List sign(Uint8List sk, Uint8List m, RandomBytes random) {
    if (!pss) _verifyOnly();
    return _pss.sign(_sk(sk), m, random: random);
  }

  @override
  bool verify(Uint8List pk, Uint8List m, Uint8List sig) {
    final RsaPublicKey k;
    try {
      k = rsaPublicKeyFromPkcs1(pk);
    } on KeyEncodingException {
      return false;
    }
    if (k.bits != bits) return false;
    return pss ? _pss.verify(k, m, sig) : _v15.verify(k, m, sig);
  }
}

/// One Composite ML-DSA algorithm of RFC 10073.
class CompositeMlDsa {
  final String name;
  final String oid;
  final String label;
  final MlDsa mlDsa;
  final _Trad _trad;
  final Uint8List Function(Uint8List) _ph;

  CompositeMlDsa._(this.name, this.oid, this.mlDsa, this._trad, this._ph)
    : label = 'COMPSIG-$name';

  static Uint8List _sha256(Uint8List m) => h.Sha256.sha256.digest(m);
  static Uint8List _sha512(Uint8List m) => h.Sha512.sha512.digest(m);
  static Uint8List _shake256x64(Uint8List m) => Shake.shake256.digest(m, 64);

  static final mlDsa44Rsa2048Pss = CompositeMlDsa._(
    'MLDSA44-RSA2048-PSS-SHA256',
    '1.3.6.1.5.5.7.6.37',
    MlDsa.mlDsa44,
    _RsaTrad(2048, true, h.Sha256.sha256),
    _sha256,
  );
  static final mlDsa44Rsa2048Pkcs15 = CompositeMlDsa._(
    'MLDSA44-RSA2048-PKCS15-SHA256',
    '1.3.6.1.5.5.7.6.38',
    MlDsa.mlDsa44,
    _RsaTrad(2048, false, h.Sha256.sha256),
    _sha256,
  );
  static final mlDsa44Ed25519 = CompositeMlDsa._(
    'MLDSA44-Ed25519-SHA512',
    '1.3.6.1.5.5.7.6.39',
    MlDsa.mlDsa44,
    _EdTrad(false),
    _sha512,
  );
  static final mlDsa44P256 = CompositeMlDsa._(
    'MLDSA44-ECDSA-P256-SHA256',
    '1.3.6.1.5.5.7.6.40',
    MlDsa.mlDsa44,
    _EcdsaTrad(EcCurve.p256, h.Sha256.sha256),
    _sha256,
  );
  static final mlDsa65Rsa3072Pss = CompositeMlDsa._(
    'MLDSA65-RSA3072-PSS-SHA512',
    '1.3.6.1.5.5.7.6.41',
    MlDsa.mlDsa65,
    _RsaTrad(3072, true, h.Sha256.sha256),
    _sha512,
  );
  static final mlDsa65Rsa3072Pkcs15 = CompositeMlDsa._(
    'MLDSA65-RSA3072-PKCS15-SHA512',
    '1.3.6.1.5.5.7.6.42',
    MlDsa.mlDsa65,
    _RsaTrad(3072, false, h.Sha256.sha256),
    _sha512,
  );
  static final mlDsa65Rsa4096Pss = CompositeMlDsa._(
    'MLDSA65-RSA4096-PSS-SHA512',
    '1.3.6.1.5.5.7.6.43',
    MlDsa.mlDsa65,
    _RsaTrad(4096, true, h.Sha512.sha384),
    _sha512,
  );
  static final mlDsa65Rsa4096Pkcs15 = CompositeMlDsa._(
    'MLDSA65-RSA4096-PKCS15-SHA512',
    '1.3.6.1.5.5.7.6.44',
    MlDsa.mlDsa65,
    _RsaTrad(4096, false, h.Sha512.sha384),
    _sha512,
  );
  static final mlDsa65P256 = CompositeMlDsa._(
    'MLDSA65-ECDSA-P256-SHA512',
    '1.3.6.1.5.5.7.6.45',
    MlDsa.mlDsa65,
    _EcdsaTrad(EcCurve.p256, h.Sha256.sha256),
    _sha512,
  );
  static final mlDsa65P384 = CompositeMlDsa._(
    'MLDSA65-ECDSA-P384-SHA512',
    '1.3.6.1.5.5.7.6.46',
    MlDsa.mlDsa65,
    _EcdsaTrad(EcCurve.p384, h.Sha512.sha384),
    _sha512,
  );
  static final mlDsa65Ed25519 = CompositeMlDsa._(
    'MLDSA65-Ed25519-SHA512',
    '1.3.6.1.5.5.7.6.48',
    MlDsa.mlDsa65,
    _EdTrad(false),
    _sha512,
  );
  static final mlDsa87P384 = CompositeMlDsa._(
    'MLDSA87-ECDSA-P384-SHA512',
    '1.3.6.1.5.5.7.6.49',
    MlDsa.mlDsa87,
    _EcdsaTrad(EcCurve.p384, h.Sha512.sha384),
    _sha512,
  );
  static final mlDsa87Ed448 = CompositeMlDsa._(
    'MLDSA87-Ed448-SHAKE256',
    '1.3.6.1.5.5.7.6.51',
    MlDsa.mlDsa87,
    _EdTrad(true),
    _shake256x64,
  );
  static final mlDsa87Rsa3072Pss = CompositeMlDsa._(
    'MLDSA87-RSA3072-PSS-SHA512',
    '1.3.6.1.5.5.7.6.52',
    MlDsa.mlDsa87,
    _RsaTrad(3072, true, h.Sha256.sha256),
    _sha512,
  );
  static final mlDsa87Rsa4096Pss = CompositeMlDsa._(
    'MLDSA87-RSA4096-PSS-SHA512',
    '1.3.6.1.5.5.7.6.53',
    MlDsa.mlDsa87,
    _RsaTrad(4096, true, h.Sha512.sha384),
    _sha512,
  );
  static final mlDsa87P521 = CompositeMlDsa._(
    'MLDSA87-ECDSA-P521-SHA512',
    '1.3.6.1.5.5.7.6.54',
    MlDsa.mlDsa87,
    _EcdsaTrad(EcCurve.p521, h.Sha512.sha512),
    _sha512,
  );

  static List<CompositeMlDsa> get values => [
    mlDsa44Rsa2048Pss,
    mlDsa44Rsa2048Pkcs15,
    mlDsa44Ed25519,
    mlDsa44P256,
    mlDsa65Rsa3072Pss,
    mlDsa65Rsa3072Pkcs15,
    mlDsa65Rsa4096Pss,
    mlDsa65Rsa4096Pkcs15,
    mlDsa65P256,
    mlDsa65P384,
    mlDsa65Ed25519,
    mlDsa87P384,
    mlDsa87Ed448,
    mlDsa87Rsa3072Pss,
    mlDsa87Rsa4096Pss,
    mlDsa87P521,
  ];

  static CompositeMlDsa? byName(String name) {
    final n = name.startsWith('id-') ? name.substring(3) : name;
    for (final a in values) {
      if (a.name == n) return a;
    }
    return null;
  }

  Uint8List _mPrime(Uint8List message, Uint8List? context) {
    final ctx = context ?? Uint8List(0);
    if (ctx.length > 255) throw CompositeException('context too long');
    return Uint8List.fromList([
      ..._prefix,
      ...ascii.encode(label),
      ctx.length,
      ...ctx,
      ..._ph(message),
    ]);
  }

  /// A new key pair: public key = ML-DSA public key || traditional public
  /// key; private key = ML-DSA seed (32 bytes) || traditional private key.
  (Uint8List publicKey, Uint8List privateKey) generateKeyPair({
    RandomBytes? random,
  }) {
    final rnd = random ?? OsRandom.instance;
    final seed = rnd.nextBytes(32);
    final (mpk, _) = mlDsa.keyPairFromSeed(seed);
    final (tpk, tsk) = _trad.generate(rnd);
    return (
      Uint8List.fromList([...mpk, ...tpk]),
      Uint8List.fromList([...seed, ...tsk]),
    );
  }

  /// The public key that belongs to [privateKey].
  Uint8List publicKey(Uint8List privateKey) {
    if (privateKey.length <= 32) {
      throw CompositeException('private key too short');
    }
    final (mpk, _) = mlDsa.keyPairFromSeed(
      Uint8List.sublistView(privateKey, 0, 32),
    );
    final tpk = _trad.publicKeyOf(Uint8List.sublistView(privateKey, 32));
    return Uint8List.fromList([...mpk, ...tpk]);
  }

  Uint8List sign(
    Uint8List privateKey,
    Uint8List message, {
    Uint8List? context,
    RandomBytes? random,
  }) {
    if (privateKey.length <= 32) {
      throw CompositeException('private key too short');
    }
    final rnd = random ?? OsRandom.instance;
    final mp = _mPrime(message, context);
    final (_, msk) = mlDsa.keyPairFromSeed(
      Uint8List.sublistView(privateKey, 0, 32),
    );
    final ms = mlDsa.sign(
      msk,
      mp,
      context: Uint8List.fromList(ascii.encode(label)),
      random: rnd,
    );
    final ts = _trad.sign(Uint8List.sublistView(privateKey, 32), mp, rnd);
    msk.fillRange(0, msk.length, 0);
    return Uint8List.fromList([...ms, ...ts]);
  }

  bool verify(
    Uint8List publicKey,
    Uint8List message,
    Uint8List signature, {
    Uint8List? context,
  }) {
    if ((context?.length ?? 0) > 255) return false;
    final pl = mlDsa.publicKeyLength, sl = mlDsa.signatureLength;
    if (publicKey.length <= pl || signature.length <= sl) return false;
    final mp = _mPrime(message, context);
    final okM = mlDsa.verify(
      Uint8List.sublistView(publicKey, 0, pl),
      mp,
      Uint8List.sublistView(signature, 0, sl),
      context: Uint8List.fromList(ascii.encode(label)),
    );
    final okT = _trad.verify(
      Uint8List.sublistView(publicKey, pl),
      mp,
      Uint8List.sublistView(signature, sl),
    );
    return okM && okT;
  }
}
