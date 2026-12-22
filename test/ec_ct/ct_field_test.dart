// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

import 'dart:typed_data';

import 'package:castellum/src/math/ct_mod.dart';
import 'package:test/test.dart';

class _Rng {
  int _s;
  _Rng(this._s);
  int next() {
    _s = (_s * 1103515245 + 12345) & 0x7FFFFFFF;
    return (_s >> 16) & 0xFF;
  }

  BigInt big(int bytes) {
    var x = BigInt.zero;
    for (var i = 0; i < bytes; i++) {
      x = (x << 8) + BigInt.from(next());
    }
    return x;
  }
}

final _moduli = <String, BigInt>{
  'P-256 p': BigInt.parse(
    'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff',
    radix: 16,
  ),
  'P-256 n': BigInt.parse(
    'ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551',
    radix: 16,
  ),
  'secp256k1 p': BigInt.parse(
    'fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f',
    radix: 16,
  ),
  'P-384 p':
      (BigInt.one << 384) -
      (BigInt.one << 128) -
      (BigInt.one << 96) +
      (BigInt.one << 32) -
      BigInt.one,
  'P-521 p': (BigInt.one << 521) - BigInt.one,
  'small 101': BigInt.from(101),
};

void main() {
  _moduli.forEach((name, m) {
    test('$name: add, sub, mul, inv, select, isZero against BigInt', () {
      final f = CtModField(m);
      final rng = _Rng(m.bitLength);
      final bytes = (m.bitLength + 7) ~/ 8 + 1;
      final specials = [
        BigInt.zero,
        BigInt.one,
        m - BigInt.one,
        m - BigInt.two,
      ];
      final values = [
        ...specials,
        for (var i = 0; i < 60; i++) rng.big(bytes) % m,
      ];
      for (var i = 0; i < values.length; i++) {
        final a = values[i];
        final b = values[(i * 7 + 3) % values.length];
        final fa = f.fromBigInt(a), fb = f.fromBigInt(b);
        expect(f.toBigInt(fa), equals(a));
        final r = Int32List(f.limbs);
        f.add(r, fa, fb);
        expect(f.toBigInt(r), equals((a + b) % m), reason: 'add');
        f.sub(r, fa, fb);
        expect(f.toBigInt(r), equals((a - b) % m), reason: 'sub');
        f.mul(r, fa, fb);
        expect(f.toBigInt(r), equals((a * b) % m), reason: 'mul');
        f.sqr(r, fa);
        expect(f.toBigInt(r), equals((a * a) % m), reason: 'sqr');
        f.neg(r, fa);
        expect(f.toBigInt(r), equals((-a) % m), reason: 'neg');
        if (a != BigInt.zero) {
          f.inv(r, fa);
          expect(f.toBigInt(r), equals(a.modInverse(m)), reason: 'inv');
        }
        f.select(r, fa, fb, 1);
        expect(f.toBigInt(r), equals(a));
        f.select(r, fa, fb, 0);
        expect(f.toBigInt(r), equals(b));
        expect(f.isZero(fa), equals(a == BigInt.zero ? 1 : 0));
        expect(f.equals(fa, fb), equals(a == b ? 1 : 0));
        // aliasing
        final c = Int32List.fromList(fa);
        f.mul(c, c, c);
        expect(f.toBigInt(c), equals((a * a) % m), reason: 'alias');
      }
    });
  });
}
