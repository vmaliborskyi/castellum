// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// RSA keys in PKCS #1 (RFC 8017, A.1), on the keys of lib/src/rsa,
/// written by us:
///
///     RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
///     RSAPrivateKey ::= SEQUENCE { version Version (two-prime: 0),
///       modulus, publicExponent, privateExponent, prime1, prime2,
///       exponent1, exponent2, coefficient INTEGER }
///
/// Multi-prime keys (version 1) are refused; a private key is checked for
/// consistency when read (see [RsaPrivateKey]).
library;

import 'dart:typed_data';

import '../rsa/rsa.dart';
import 'der.dart';

Uint8List rsaPublicKeyToPkcs1(RsaPublicKey k) =>
    Der.sequence([Der.integer(k.n), Der.integer(k.e)]);

RsaPublicKey rsaPublicKeyFromPkcs1(Uint8List der) {
  final top = DerReader(der);
  final s = top.sequence();
  top.expectEnd();
  final n = s.integer(), e = s.integer();
  s.expectEnd();
  try {
    return RsaPublicKey(n, e);
  } on RsaException catch (x) {
    throw KeyEncodingException(x.message);
  }
}

Uint8List rsaPrivateKeyToPkcs1(RsaPrivateKey k) => Der.sequence([
  Der.smallInteger(0),
  for (final v in [k.n, k.e, k.d, k.p, k.q, k.dp, k.dq, k.qinv]) Der.integer(v),
]);

RsaPrivateKey rsaPrivateKeyFromPkcs1(Uint8List der) {
  final top = DerReader(der);
  final s = top.sequence();
  top.expectEnd();
  if (s.integer() != BigInt.zero) {
    throw KeyEncodingException(
      'only two-prime RSA keys (version 0) are supported',
    );
  }
  final v = [for (var i = 0; i < 8; i++) s.integer()];
  s.expectEnd();
  try {
    return RsaPrivateKey(
      n: v[0],
      e: v[1],
      d: v[2],
      p: v[3],
      q: v[4],
      dp: v[5],
      dq: v[6],
      qinv: v[7],
    );
  } on RsaException catch (x) {
    throw KeyEncodingException('inconsistent RSA private key: ${x.message}');
  }
}
