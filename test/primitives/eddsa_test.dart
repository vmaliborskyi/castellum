// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Ed25519 (pure, ctx, ph) and Ed448 (pure, ph): all RFC 8032 vectors,
/// Wycheproof (297 cases), strictness and constant-time checks.
library test.primitives.eddsa_test;

import 'dart:typed_data';

import 'package:castellum/primitives.dart';
import 'package:castellum/src/math/ct_mod.dart';
import 'package:test/test.dart';

import 'package:castellum_test_vectors/wycheproof/data/ed25519_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/ed448_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/src/util.dart';

import 'rfc8032_vectors.dart';

void main() {
  group('RFC 8032', () {
    for (final (alg, name, sk, pk, msg, ctx, sig) in rfc8032Vectors) {
      test('$alg $name', () {
        final s = hex(sk), m = hex(msg), c = hex(ctx);
        final Uint8List ours;
        final bool ok;
        switch (alg) {
          case 'Ed25519':
            ours = Ed25519.instance.sign(s, m);
            ok = Ed25519.instance.verify(hex(pk), m, hex(sig));
          case 'Ed25519ctx':
            ours = Ed25519.instance.sign(s, m, context: c);
            ok = Ed25519.instance.verify(hex(pk), m, hex(sig), context: c);
          case 'Ed25519ph':
            ours = Ed25519.instance.signPrehashed(s, m);
            ok = Ed25519.instance.verifyPrehashed(hex(pk), m, hex(sig));
          case 'Ed448':
            ours = Ed448.instance.sign(s, m, context: c);
            ok = Ed448.instance.verify(hex(pk), m, hex(sig), context: c);
          case 'Ed448ph':
            ours = Ed448.instance.signPrehashed(s, m, context: c);
            ok = Ed448.instance.verifyPrehashed(
              hex(pk),
              m,
              hex(sig),
              context: c,
            );
          default:
            throw StateError(alg);
        }
        final pub = alg.startsWith('Ed25519')
            ? Ed25519.instance.publicKey(s)
            : Ed448.instance.publicKey(s);
        expect(toHex(pub), pk);
        expect(toHex(ours), sig);
        expect(ok, isTrue);
      });
    }
  });

  group('verification is strict', () {
    final e = Ed25519.instance;
    final seed = Uint8List(32)..[0] = 1;
    final pk = e.publicKey(seed);
    final m = Uint8List.fromList([1, 2, 3]);
    final sig = e.sign(seed, m);
    test('changed message, signature or key fails', () {
      expect(e.verify(pk, m, sig), isTrue);
      expect(e.verify(pk, Uint8List.fromList([1, 2, 4]), sig), isFalse);
      for (final i in [0, 31, 32, 63]) {
        expect(e.verify(pk, m, Uint8List.fromList(sig)..[i] ^= 1), isFalse);
      }
      expect(e.verify(Uint8List.fromList(pk)..[0] ^= 1, m, sig), isFalse);
      expect(e.verify(pk, m, sig.sublist(0, 63)), isFalse);
    });
    test('S + L (malleability) is refused', () {
      final l =
          (BigInt.one << 252) +
          BigInt.parse('27742317777372353535851937790883648493');
      var s = BigInt.zero;
      for (var i = 63; i >= 32; i--) {
        s = (s << 8) | BigInt.from(sig[i]);
      }
      final s2 = s + l;
      final forged = Uint8List.fromList(sig);
      var x = s2;
      for (var i = 32; i < 64; i++) {
        forged[i] = (x & BigInt.from(0xff)).toInt();
        x >>= 8;
      }
      expect(e.verify(pk, m, forged), isFalse);
    });
    test('contexts separate signatures', () {
      final c = Uint8List.fromList([7]);
      final s1 = e.sign(seed, m, context: c);
      expect(e.verify(pk, m, s1), isFalse);
      expect(e.verify(pk, m, s1, context: Uint8List.fromList([8])), isFalse);
      expect(() => e.sign(seed, m, context: Uint8List(0)), throwsArgumentError);
      final s448 = Ed448.instance.sign(Uint8List(57), m, context: c);
      expect(
        Ed448.instance.verify(Ed448.instance.publicKey(Uint8List(57)), m, s448),
        isFalse,
      );
    });
  });

  test('signing work does not depend on the private key', () {
    final counts = <int>{};
    for (final seed in [
      Uint8List(32),
      Uint8List(32)..fillRange(0, 32, 0xff),
      Ed25519.instance.generatePrivateKey(),
    ]) {
      CtModField.debugOperationCount = 0;
      Ed25519.instance.sign(seed, Uint8List(10));
      counts.add(CtModField.debugOperationCount);
    }
    expect(counts, hasLength(1));
  });

  for (final (name, json, verify) in [
    (
      'Ed25519',
      ed25519TestJson,
      (Uint8List pk, Uint8List m, Uint8List s) =>
          Ed25519.instance.verify(pk, m, s),
    ),
    (
      'Ed448',
      ed448TestJson,
      (Uint8List pk, Uint8List m, Uint8List s) =>
          Ed448.instance.verify(pk, m, s),
    ),
  ]) {
    group('Wycheproof $name', () {
      runFile(
        json,
        (g) => 'key ${(g['publicKey'] as Map)['pk']}'.substring(0, 20),
        (g, t) {
          final pk = hex((g['publicKey'] as Map)['pk'] as String);
          return verify(pk, hex(t['msg']), hex(t['sig']))
              ? ok
              : rejected('signature not valid');
        },
      );
    });
  }
}
