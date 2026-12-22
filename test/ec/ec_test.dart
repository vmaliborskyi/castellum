// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// P-256, P-384, P-521, ECDSA and ECDH of lib/src/ec: RFC 6979 A.2.5 to
/// A.2.7 (public keys and deterministic signatures for SHA-1 to SHA-512),
/// hedged signatures, every Wycheproof ECDSA file for these curves with
/// SHA-2 and SHA-3 (DER and P1363) and the ECDH point files, point
/// encodings and refused keys.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:castellum/src/ec/curve.dart';
import 'package:castellum/src/ec/ecdsa.dart';
import 'package:castellum/src/foundation/os_random.dart';
import 'package:castellum/src/hash/hash.dart';
import 'package:castellum/src/hash/sha1.dart';
import 'package:castellum/src/hash/sha256.dart';
import 'package:castellum/src/hash/sha3.dart';
import 'package:castellum/src/hash/sha512.dart';
import 'package:test/test.dart';

import 'data/rfc6979_vectors.dart';
import 'data/wycheproof_files.dart';

Uint8List _h(String s) => Uint8List.fromList([
  for (var i = 0; i < s.length; i += 2)
    int.parse(s.substring(i, i + 2), radix: 16),
]);
String _x(List<int> b) =>
    b.map((v) => v.toRadixString(16).padLeft(2, '0')).join();

Hash _hash(String name) => switch (name) {
  'SHA-1' => Sha1.sha1,
  'SHA-224' => Sha256.sha224,
  'SHA-256' => Sha256.sha256,
  'SHA-384' => Sha512.sha384,
  'SHA-512' => Sha512.sha512,
  'SHA3-256' => Sha3.sha3_256,
  'SHA3-384' => Sha3.sha3_384,
  'SHA3-512' => Sha3.sha3_512,
  _ => throw ArgumentError(name),
};

final class _Seq implements RandomBytes {
  int i = 0;
  @override
  Uint8List nextBytes(int n) =>
      Uint8List.fromList(List.generate(n, (_) => (i++ * 151 + 7) & 0xff));
}

void main() {
  test('curve constants: p in closed form, G on the curve, n·G = O', () {
    final two = BigInt.two;
    expect(
      EcCurve.p256.p,
      two.pow(256) - two.pow(224) + two.pow(192) + two.pow(96) - BigInt.one,
    );
    expect(
      EcCurve.p384.p,
      two.pow(384) - two.pow(128) - two.pow(96) + two.pow(32) - BigInt.one,
    );
    expect(EcCurve.p521.p, two.pow(521) - BigInt.one);
    for (final c in EcCurve.all) {
      final x = c.gx, y = c.gy;
      expect(
        (y * y - (x * x * x - BigInt.from(3) * x + c.b)) % c.p,
        BigInt.zero,
      );
      final g = Uint8List.fromList([
        4,
        ..._h(x.toRadixString(16).padLeft(2 * c.fieldLength, '0')),
        ..._h(y.toRadixString(16).padLeft(2 * c.fieldLength, '0')),
      ]);
      // (n − 1)·G + 1·G = O, and 1·G = G
      expect(c.mulAddPublic(c.n - BigInt.one, BigInt.one, g), isNull);
      expect(c.mulAddPublic(BigInt.one, BigInt.zero, g), (x, y));
    }
  });

  group('RFC 6979', () {
    for (final v in rfc6979Vectors) {
      final curve = EcCurve.byName(v['curve'] as String)!;
      final x = _h(v['x'] as String);
      test('${curve.name}: public key', () {
        final pub = curve.publicKey(x);
        expect(_x(pub), '04${v['ux']}${v['uy']}');
        expect(_x(curve.validatePoint(curve.compressPoint(pub))), _x(pub));
      });
      for (final s in (v['sigs'] as List).cast<Map<String, String>>()) {
        test('${curve.name} ${s['hash']} "${s['msg']}"', () {
          final e = Ecdsa(curve, _hash(s['hash']!));
          final m = ascii.encode(s['msg']!);
          final sig = e.sign(x, m, deterministic: true);
          expect(_x(sig), '${s['r']}${s['s']}');
          final pub = curve.publicKey(x);
          expect(e.verify(pub, m, sig), isTrue);
          // hedged: fresh nonce, still valid
          final h1 = e.sign(x, m), h2 = e.sign(x, m, random: _Seq());
          expect(h1, isNot(sig));
          expect(h2, isNot(h1));
          expect(e.verify(pub, m, h1), isTrue);
          expect(e.verify(pub, m, h2), isTrue);
          // DER round trip
          expect(ecdsaFromDer(ecdsaToDer(sig), curve.scalarLength), sig);
          // a changed message or signature
          expect(e.verify(pub, ascii.encode('${s['msg']}!'), sig), isFalse);
          final bad = Uint8List.fromList(sig)..[sig.length - 1] ^= 1;
          expect(e.verify(pub, m, bad), isFalse);
        });
      }
    }
  });

  group('Wycheproof ECDSA', () {
    for (final (name, json) in ecdsaFiles) {
      test(name, () {
        final j = jsonDecode(json) as Map<String, dynamic>;
        final p1363 = name.endsWith('_p1363');
        var n = 0;
        for (final g
            in (j['testGroups'] as List).cast<Map<String, dynamic>>()) {
          final pk = g['publicKey'] as Map<String, dynamic>;
          final curve = EcCurve.byName(pk['curve'] as String)!;
          final e = Ecdsa(curve, _hash(g['sha'] as String));
          final q = _h(pk['uncompressed'] as String);
          for (final t in (g['tests'] as List).cast<Map<String, dynamic>>()) {
            final sigIn = _h(t['sig'] as String);
            final sig = p1363 ? sigIn : ecdsaFromDer(sigIn, curve.scalarLength);
            final ok = sig != null && e.verify(q, _h(t['msg'] as String), sig);
            final r = t['result'];
            if (r == 'valid') {
              expect(ok, isTrue, reason: '${t['tcId']} ${t['comment']}');
            } else if (r == 'invalid') {
              expect(ok, isFalse, reason: '${t['tcId']} ${t['comment']}');
            }
            n++;
          }
        }
        expect(n, greaterThan(100));
      });
    }
  });

  group('Wycheproof ECDH', () {
    for (final (name, json) in ecdhFiles) {
      test(name, () {
        final j = jsonDecode(json) as Map<String, dynamic>;
        var n = 0;
        for (final g
            in (j['testGroups'] as List).cast<Map<String, dynamic>>()) {
          final curve = EcCurve.byName(g['curve'] as String)!;
          for (final t in (g['tests'] as List).cast<Map<String, dynamic>>()) {
            Uint8List? z;
            try {
              z = curve.ecdh(
                _h(t['private'] as String),
                _h(t['public'] as String),
              );
            } on EcException {
              z = null;
            }
            final r = t['result'];
            final why = '${t['tcId']} ${t['comment']}';
            if (r == 'valid') {
              expect(z == null ? null : _x(z), t['shared'], reason: why);
            } else if (r == 'invalid') {
              expect(z, isNull, reason: why);
            } else if (z != null) {
              expect(_x(z), t['shared'], reason: why);
            }
            n++;
          }
        }
        expect(n, greaterThan(100));
      });
    }
  });

  test('keys: generation, range, encodings', () {
    for (final c in EcCurve.all) {
      final d = c.generatePrivateKey();
      expect(d, hasLength(c.scalarLength));
      final pub = c.publicKey(d);
      expect(pub, hasLength(c.pointLength));
      final other = c.generatePrivateKey();
      expect(c.ecdh(d, c.publicKey(other)), c.ecdh(other, pub));
      final n = _h(c.n.toRadixString(16).padLeft(2 * c.scalarLength, '0'));
      for (final bad in [Uint8List(c.scalarLength), n]) {
        expect(() => c.publicKey(bad), throwsA(isA<EcException>()));
      }
      // leading zeros are fine, a non-zero byte in front is not
      expect(c.publicKey([0, ...d]), pub);
      expect(() => c.publicKey([1, ...d]), throwsA(isA<EcException>()));
      // points: compressed both ways, bad prefixes, off the curve, O
      expect(c.validatePoint(c.compressPoint(pub)), pub);
      for (final bad in [
        <int>[],
        [0],
        [4, ...pub.sublist(1, pub.length - 1)],
        [6, ...pub.sublist(1)],
        [7, ...pub.sublist(1)],
        Uint8List.fromList(pub)..[pub.length - 1] ^= 1,
        [4, ...Uint8List(2 * c.fieldLength)],
      ]) {
        expect(() => c.validatePoint(bad), throwsA(isA<EcException>()));
      }
    }
  });

  test('DER signatures: strict', () {
    final c = EcCurve.p256;
    final e = Ecdsa(c, Sha256.sha256);
    final d = c.generatePrivateKey();
    final sig = e.sign(d, [1, 2, 3]);
    final der = ecdsaToDer(sig);
    expect(ecdsaFromDer(der, 32), sig);
    expect(ecdsaFromDer([...der, 0], 32), isNull);
    // long-form length where short form fits
    final long = [0x30, 0x81, der[1], ...der.sublist(2)];
    expect(ecdsaFromDer(long, 32), isNull);
    expect(ecdsaFromDer(der.sublist(0, der.length - 1), 32), isNull);
  });
}
