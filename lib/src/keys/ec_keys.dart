// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// EC private keys as SEC 1 ECPrivateKey (RFC 5915), on the curves of
/// lib/src/ec, written by us:
///
///     ECPrivateKey ::= SEQUENCE {
///       version        INTEGER { ecPrivkeyVer1(1) },
///       privateKey     OCTET STRING,
///       parameters [0] ECParameters {{ NamedCurve }} OPTIONAL,
///       publicKey  [1] BIT STRING OPTIONAL }
///
/// Only named curves are accepted. The private key is written with the
/// length of the group order, as RFC 5915 requires; on reading, a shorter
/// value (some encoders drop leading zeros) is accepted.
library;

import 'dart:typed_data';

import '../ec/curve.dart';
import 'der.dart';
import 'key_types.dart';

/// An EC public key: the curve and the point, uncompressed SEC 1 (checked
/// to be on the curve).
final class EcPublicKey implements PublicKeyData {
  final EcCurve curve;
  final Uint8List point;

  EcPublicKey(this.curve, List<int> point) : point = _checked(curve, point);

  static Uint8List _checked(EcCurve c, List<int> p) {
    try {
      return c.validatePoint(p);
    } on EcException catch (e) {
      throw KeyEncodingException('invalid EC public key: ${e.message}');
    }
  }
}

/// An EC private key: the curve and d ([EcCurve.scalarLength] bytes,
/// 1 <= d < n).
final class EcPrivateKey implements PrivateKeyData {
  final EcCurve curve;
  final Uint8List d;

  EcPrivateKey(this.curve, List<int> d) : d = _checked(curve, d);

  static Uint8List _checked(EcCurve c, List<int> d) {
    try {
      return c.checkPrivateKey(d);
    } on EcException {
      throw KeyEncodingException('EC private key out of range');
    }
  }

  EcPublicKey get publicKey => EcPublicKey(curve, curve.publicKey(d));

  /// Overwrites d with zeros.
  void destroy() => d.fillRange(0, d.length, 0);
}

/// [d] (a valid private key of [curve]) as SEC 1 DER.
Uint8List ecPrivateKeyToSec1(
  EcCurve curve,
  List<int> d, {
  bool includeParameters = true,
  bool includePublicKey = true,
}) {
  final k = curve.checkPrivateKey(d);
  return Der.sequence([
    Der.smallInteger(1),
    Der.octetString(k),
    if (includeParameters) Der.explicit(0, Der.oid(curve.oid)),
    if (includePublicKey) Der.explicit(1, Der.bitString(curve.publicKey(k))),
  ]);
}

/// Reads a SEC 1 ECPrivateKey: the curve and d ([EcCurve.scalarLength]
/// bytes). [curve] is the one of a surrounding structure (PKCS #8); the
/// key's own parameters, if present, must name the same curve. A public
/// key inside must belong to d. Throws [KeyEncodingException].
(EcCurve, Uint8List) ecPrivateKeyFromSec1(Uint8List der, {EcCurve? curve}) {
  final top = DerReader(der);
  final s = top.sequence();
  top.expectEnd();
  if (s.integer() != BigInt.one) {
    throw KeyEncodingException('ECPrivateKey version must be 1');
  }
  final dBytes = s.octetString();
  var c = curve;
  if (s.nextTag == 0xa0) {
    final e = s.explicit(0);
    if (e.nextTag != tagOid) {
      throw KeyEncodingException('EC parameters must be a named curve');
    }
    final oid = e.oid();
    e.expectEnd();
    final own = EcCurve.byOid(oid);
    if (own == null) {
      throw KeyCurveUnsupportedException('curve $oid is not supported');
    }
    if (c != null && !identical(c, own)) {
      throw KeyEncodingException(
        'curve of the key differs from the algorithm identifier',
      );
    }
    c ??= own;
  }
  if (c == null) {
    throw KeyEncodingException('EC private key without curve');
  }
  if (dBytes.isEmpty || dBytes.length > c.scalarLength) {
    throw KeyEncodingException('EC private key of wrong length');
  }
  final Uint8List d;
  try {
    d = c.checkPrivateKey(dBytes);
  } on EcException {
    throw KeyEncodingException('EC private key out of range');
  }
  if (s.nextTag == 0xa1) {
    final e = s.explicit(1);
    final point = e.bitString();
    e.expectEnd();
    final Uint8List given;
    try {
      given = c.validatePoint(point);
    } on EcException catch (x) {
      throw KeyEncodingException('invalid EC public key: ${x.message}');
    }
    final own = c.publicKey(d);
    var diff = given.length ^ own.length;
    for (var i = 0; i < own.length && i < given.length; i++) {
      diff |= own[i] ^ given[i];
    }
    if (diff != 0) {
      throw KeyEncodingException(
        'public key does not belong to the private key',
      );
    }
  }
  s.expectEnd();
  return (c, d);
}
