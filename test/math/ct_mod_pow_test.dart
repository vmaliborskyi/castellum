// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// CtModField.powSecret against BigInt.modPow for moduli from 255 to 4096
/// bits, and the constant-time property: the number of field operations
/// depends only on the length of the exponent, never on its value.
library;

import 'dart:math';
import 'dart:typed_data';

import 'package:castellum/src/foundation/big_int.dart';
import 'package:castellum/src/math/ct_mod.dart';
import 'package:test/test.dart';

const _dart2js = identical(1, 1.0);

void main() {
  final rnd = Random(7);
  Uint8List bytes(int n) =>
      Uint8List.fromList(List.generate(n, (_) => rnd.nextInt(256)));
  BigInt oddModulus(int bits) {
    final b = bytes((bits + 7) >> 3);
    b[0] |= 0x80 >> ((8 - bits % 8) % 8);
    b[0] &= 0xff >> ((8 - bits % 8) % 8);
    b[b.length - 1] |= 1;
    return bigIntFromBytes(b);
  }

  for (final bits in [255, 521, 1024, 2048, if (!_dart2js) 4096]) {
    test('powSecret = modPow, $bits-bit modulus', () {
      final rounds = bits >= 2048 ? 2 : 6;
      for (var i = 0; i < rounds; i++) {
        final m = oddModulus(bits);
        final f = CtModField(m);
        final a = bigIntFromBytes(bytes((bits + 7) >> 3)) % m;
        final e = bytes((bits + 7) >> 3);
        final r = f.zero();
        f.powSecret(r, f.fromBigInt(a), e);
        expect(f.toBigInt(r), a.modPow(bigIntFromBytes(e), m));
      }
    });
  }

  test('powSecret edge exponents and aliasing', () {
    final m = oddModulus(256);
    final f = CtModField(m);
    final a = BigInt.from(123456789);
    for (final e in [
      <int>[],
      [0],
      [1],
      [0, 0, 0, 2],
      [0xff, 0xff],
    ]) {
      final x = f.fromBigInt(a);
      f.powSecret(x, x, e); // r aliases a
      expect(f.toBigInt(x), a.modPow(bigIntFromBytes(e), m), reason: '$e');
    }
  });

  test('powSecret: operation count independent of the exponent value', () {
    var asserts = false;
    assert(asserts = true);
    if (!asserts) return; // counted only with assertions on
    final f = CtModField(oddModulus(512));
    final a = f.fromBigInt(BigInt.from(3));
    final counts = <int>{};
    for (final e in [
      Uint8List(64),
      Uint8List(64)..fillRange(0, 64, 0xff),
      bytes(64),
      bytes(64),
    ]) {
      CtModField.debugOperationCount = 0;
      f.powSecret(f.zero(), a, e);
      counts.add(CtModField.debugOperationCount);
    }
    expect(counts.length, 1, reason: '$counts');
  });
}
