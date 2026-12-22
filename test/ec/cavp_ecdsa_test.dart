// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// NIST CAVP FIPS 186-4 ECDSA vectors for P-256, P-384, P-521: SigVer
/// (verification with SHA-1 to SHA-512, valid and altered signatures,
/// messages and keys), SigGen (signatures with the given d and k), PKV
/// (public key validation) and KeyPair (Q = d·G).
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:castellum/src/ec/curve.dart';
import 'package:castellum/src/ec/ecdsa.dart';
import 'package:castellum/src/hash/hash.dart';
import 'package:castellum/src/hash/sha1.dart';
import 'package:castellum/src/hash/sha256.dart';
import 'package:castellum/src/hash/sha512.dart';
import 'package:test/test.dart';

import 'data/cavp_ecdsa.dart';

Uint8List _h(String s) {
  final t = s.length.isOdd ? '0$s' : s;
  return Uint8List.fromList([
    for (var i = 0; i < t.length; i += 2)
      int.parse(t.substring(i, i + 2), radix: 16),
  ]);
}

String _x(List<int> b) =>
    b.map((v) => v.toRadixString(16).padLeft(2, '0')).join();

Hash _hash(String name) => switch (name) {
  'SHA-1' => Sha1.sha1,
  'SHA-224' => Sha256.sha224,
  'SHA-256' => Sha256.sha256,
  'SHA-384' => Sha512.sha384,
  'SHA-512' => Sha512.sha512,
  _ => throw ArgumentError(name),
};

Uint8List _fixed(String hex, int len) {
  final b = _h(hex);
  if (b.length > len) {
    // CAVP may write a value with a leading zero byte
    return Uint8List.sublistView(b, b.length - len);
  }
  return Uint8List(len)..setRange(len - b.length, len, b);
}

Uint8List _point(EcCurve c, String qx, String qy) => Uint8List.fromList([
  4,
  ..._fixed(qx, c.fieldLength),
  ..._fixed(qy, c.fieldLength),
]);

void main() {
  final data = jsonDecode(cavpEcdsaJson) as Map<String, dynamic>;
  List<Map<String, dynamic>> list(String k) =>
      (data[k] as List).cast<Map<String, dynamic>>();

  test('SigVer: ${list('sigver').length} cases', () {
    var pass = 0;
    for (final t in list('sigver')) {
      final c = EcCurve.byName(t['curve'] as String)!;
      final e = Ecdsa(c, _hash(t['hash'] as String));
      final sig = Uint8List.fromList([
        ..._fixed(t['R'] as String, c.scalarLength),
        ..._fixed(t['S'] as String, c.scalarLength),
      ]);
      final ok = e.verify(
        _point(c, t['Qx'] as String, t['Qy'] as String),
        _h(t['Msg'] as String),
        sig,
      );
      expect(ok, t['ok'], reason: '${t['curve']} ${t['hash']} ${t['Msg']}');
      if (ok) pass++;
    }
    expect(pass, greaterThan(20));
  });

  test('SigGen with the given k: ${list('siggen').length} cases', () {
    for (final t in list('siggen')) {
      final c = EcCurve.byName(t['curve'] as String)!;
      final e = Ecdsa(c, _hash(t['hash'] as String));
      final d = _fixed(t['d'] as String, c.scalarLength);
      final q = _point(c, t['Qx'] as String, t['Qy'] as String);
      expect(c.publicKey(d), q);
      final m = _h(t['Msg'] as String);
      final sig = e.signDigestWithNonceForTest(
        d,
        e.hash.digest(m),
        _fixed(t['k'] as String, c.scalarLength),
      );
      expect(
        _x(sig),
        _x([
          ..._fixed(t['R'] as String, c.scalarLength),
          ..._fixed(t['S'] as String, c.scalarLength),
        ]),
      );
      expect(e.verify(q, m, sig), isTrue);
    }
  });

  test('PKV: ${list('pkv').length} cases', () {
    for (final t in list('pkv')) {
      final c = EcCurve.byName(t['curve'] as String)!;
      bool valid;
      try {
        // Coordinates may be longer than the field (out of range tests).
        final x = _h(t['Qx'] as String), y = _h(t['Qy'] as String);
        if (x.length > c.fieldLength || y.length > c.fieldLength) {
          valid = false;
        } else {
          c.validatePoint(_point(c, t['Qx'] as String, t['Qy'] as String));
          valid = true;
        }
      } on EcException {
        valid = false;
      }
      expect(valid, t['ok'], reason: '${t['curve']} ${t['Qx']}');
    }
  });

  test('KeyPair: ${list('keypair').length} cases', () {
    for (final t in list('keypair')) {
      final c = EcCurve.byName(t['curve'] as String)!;
      expect(
        c.publicKey(_fixed(t['d'] as String, c.scalarLength)),
        _point(c, t['Qx'] as String, t['Qy'] as String),
      );
    }
  });
}
