// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// The 31-bit-limb exponentiation of 64-bit platforms against BigInt.modPow:
/// moduli around every limb boundary, the edge exponents, and values whose
/// bytes straddle two limbs. On dart2js (32-bit ints) powSecret takes the
/// 24-bit path, which the same comparisons cover.
library;

import 'dart:math';

import 'package:castellum/src/foundation/big_int.dart';
import 'package:castellum/src/math/ct_mod.dart';
import 'package:test/test.dart';

BigInt _random(Random r, int bits) {
  var x = BigInt.zero;
  for (var i = 0; i < (bits + 7) ~/ 8; i++) {
    x = (x << 8) | BigInt.from(r.nextInt(256));
  }
  return x & ((BigInt.one << bits) - BigInt.one);
}

void _check(BigInt m, BigInt a, BigInt e) {
  final f = CtModField(m);
  final out = f.zero();
  final eb = bigIntToBytes(e, (e.bitLength + 7) ~/ 8 + 1);
  f.powSecret(out, f.fromBigInt(a), eb);
  expect(f.toBigInt(out), a.modPow(e, m), reason: 'm=$m a=$a e=$e');
}

void main() {
  final r = Random(31);

  test('moduli around the limb boundaries', () {
    for (var k = 2; k <= 70; k++) {
      for (final bits in [31 * k - 2, 31 * k - 1, 31 * k, 31 * k + 1]) {
        final m = _random(r, bits) | BigInt.one | (BigInt.one << (bits - 1));
        _check(m, _random(r, bits) % m, _random(r, 64));
      }
    }
  });

  test('edge exponents and bases', () {
    final m = _random(r, 2048) | BigInt.one | (BigInt.one << 2047);
    final a = _random(r, 2048) % m;
    for (final e in [
      BigInt.zero,
      BigInt.one,
      BigInt.two,
      BigInt.from(15),
      BigInt.from(16),
      m - BigInt.one,
      (BigInt.one << 2048) - BigInt.one,
    ]) {
      _check(m, a, e);
    }
    for (final b in [BigInt.zero, BigInt.one, m - BigInt.one]) {
      _check(m, b, _random(r, 2048));
    }
  });

  test('random sizes, 300 cases', () {
    for (var i = 0; i < 300; i++) {
      final bits = 64 + r.nextInt(4100);
      final m = _random(r, bits) | BigInt.one | (BigInt.one << (bits - 1));
      _check(m, _random(r, bits) % m, _random(r, 8 + r.nextInt(300)));
    }
  });
}
