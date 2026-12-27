// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// lib/src/math/ct_nat.dart and CtModField.secret against BigInt, on every
/// platform: random values, edge values, and fields of secret moduli that
/// must give the same results as fields made from a BigInt.
library;

import 'dart:math';
import 'dart:typed_data';

import 'package:castellum/src/foundation/big_int.dart';
import 'package:castellum/src/math/ct_mod.dart';
import 'package:castellum/src/math/ct_nat.dart';
import 'package:test/test.dart';

const _dart2js = identical(1, 1.0);

void main() {
  final rnd = Random(11);
  Uint8List bytes(int n) =>
      Uint8List.fromList(List.generate(n, (_) => rnd.nextInt(256)));
  BigInt val(Int32List a) {
    var x = BigInt.zero;
    for (var i = a.length - 1; i >= 0; i--) {
      x = (x << 24) + BigInt.from(a[i]);
    }
    return x;
  }

  Int32List nat(BigInt x, int limbs) =>
      natFromBytesBE(bigIntToBytes(x, 3 * limbs), limbs);
  BigInt randBig(int nbytes) => bigIntFromBytes(bytes(nbytes));
  List<BigInt> samples(int nbytes) => [
    BigInt.zero,
    BigInt.one,
    (BigInt.one << (8 * nbytes)) - BigInt.one,
    BigInt.one << (8 * nbytes - 1),
    for (var i = 0; i < 30; i++) randBig(nbytes),
    for (var i = 0; i < 10; i++) randBig(1 + rnd.nextInt(nbytes)),
  ];

  test('bytes, add, sub, less, equals, select, shifts', () {
    for (final nb in [1, 3, 17, 64, 129]) {
      final l = natLimbs(nb) + 1;
      final xs = samples(nb);
      for (var i = 0; i < xs.length; i++) {
        final a = xs[i], b = xs[(i * 7 + 3) % xs.length];
        final na = nat(a, l), nbn = nat(b, l);
        expect(val(natFromBytesBE(bigIntToBytes(a, nb), l)), a);
        expect(bigIntFromBytes(natToBytesBE(na, nb)), a);
        final r = Int32List(l);
        final c = natAdd(r, na, nbn);
        expect(val(r) + (BigInt.from(c) << (24 * l)), a + b);
        final br = natSub(r, na, nbn);
        expect(br, a < b ? 1 : 0);
        expect(val(r), (a - b) % (BigInt.one << (24 * l)));
        expect(natLess(na, nbn), a < b ? 1 : 0);
        expect(natEquals(na, nbn), a == b ? 1 : 0);
        expect(natEquals(na, na), 1);
        expect(natIsZero(na), a == BigInt.zero ? 1 : 0);
        natSelect(r, na, nbn, 1);
        expect(val(r), a);
        natSelect(r, na, nbn, 0);
        expect(val(r), b);
        final s = Int32List.fromList(na);
        expect(natShr1(s), a.isOdd ? 1 : 0);
        expect(val(s), a >> 1);
        final t = Int32List.fromList(na);
        natShl1(t, 1);
        expect(val(t), ((a << 1) + BigInt.one) % (BigInt.one << (24 * l)));
      }
    }
  });

  test('mul, small mul / div / mod, divmod', () {
    for (final nb in [3, 16, 65, 128]) {
      final l = natLimbs(nb);
      final xs = samples(nb);
      for (var i = 0; i < xs.length; i++) {
        final a = xs[i], b = xs[(i * 5 + 1) % xs.length];
        final r = Int32List(2 * l);
        natMul(r, nat(a, l), nat(b, l));
        expect(val(r), a * b);
        for (final s in [3, 5, 255, 257, 65537, 2039, 4194301]) {
          final sb = BigInt.from(s);
          expect(
            natModSmall(nat(a, l), s),
            (a % sb).toInt(),
            reason: '$a % $s',
          );
          final q = Int32List(l);
          expect(natDivSmall(q, nat(a, l), s), (a % sb).toInt());
          expect(val(q), a ~/ sb);
          final m = Int32List(l + 1);
          natMulSmall(m, nat(a, l), s, 7);
          expect(val(m), a * sb + BigInt.from(7));
        }
        if (b != BigInt.zero) {
          final q = Int32List(l), rem = Int32List(l);
          natDivMod(q, rem, nat(a, l), nat(b, l));
          expect(val(q), a ~/ b, reason: '$a / $b');
          expect(val(rem), a % b);
        }
      }
    }
  });

  test('trailing zeros, secret shift, gcd', () {
    for (final nb in [8, 32, 128]) {
      final l = natLimbs(nb);
      for (var i = 0; i < (nb >= 128 ? 6 : 25); i++) {
        final z = rnd.nextInt(40);
        final a = (randBig(nb - 6) | BigInt.one) << z;
        final na = nat(a, l);
        expect(natTrailingZeros(na, 24 * l), z);
        natShrSecret(na, z, 64);
        expect(val(na), a >> z);
        final g = (randBig(3) | BigInt.one) << rnd.nextInt(5);
        final x = (randBig(nb ~/ 2) << 3) * g,
            y = (randBig(nb ~/ 2) + BigInt.one) * g;
        expect(val(natGcd(nat(x, l), nat(y, l))), x.gcd(y), reason: '$x $y');
      }
      expect(
        val(natGcd(nat(BigInt.zero, l), nat(BigInt.from(12), l))),
        BigInt.from(12),
      );
      expect(natTrailingZeros(Int32List(l), 30), 30);
    }
  });

  test('modular inverse (odd modulus, any length)', () {
    for (final nb in [2, 8, 33, 128]) {
      final l = natLimbs(nb);
      for (var i = 0; i < (nb >= 128 ? 4 : 20); i++) {
        final m = randBig(nb) | BigInt.one | (BigInt.one << (8 * nb - 2));
        final x = randBig(nb) % m;
        final (inv, ok) = natModInverse(nat(x, l), nat(m, l));
        if (x.gcd(m) == BigInt.one) {
          expect(ok, 1);
          expect(val(inv), x.modInverse(m), reason: '$x mod $m');
        } else {
          expect(ok, 0);
        }
      }
      // not invertible: 0 and a common factor
      expect(natModInverse(nat(BigInt.zero, l), nat(BigInt.from(15), l)).$2, 0);
      expect(
        natModInverse(nat(BigInt.from(6), l), nat(BigInt.from(15), l)).$2,
        0,
      );
      expect(
        val(natModInverse(nat(BigInt.from(2), l), nat(BigInt.from(15), l)).$1),
        BigInt.from(8),
      );
    }
  });

  for (final bits in [255, 1024, 2048, if (!_dart2js) 4096]) {
    test('CtModField.secret = CtModField, $bits-bit modulus', () {
      for (var i = 0; i < (bits >= 2048 ? 2 : 6); i++) {
        final b = bytes((bits + 7) >> 3);
        b[0] |= 0x80;
        b[b.length - 1] |= 1;
        final m = bigIntFromBytes(b);
        final f = CtModField.secret(b), g = CtModField(m);
        expect(f.secretModulus, isTrue);
        expect(f.modulus, m);
        final a = randBig(b.length) % m, c = randBig(b.length) % m;
        final ab = bigIntToBytes(a, b.length), cb = bigIntToBytes(c, b.length);
        final fa = f.fromBytesBE(ab), fc = f.fromBytesBE(cb);
        final r = f.zero();
        f.mul(r, fa, fc);
        expect(bigIntFromBytes(f.toBytesBE(r, b.length)), a * c % m);
        expect(
          f.toBytesBE(fa, b.length),
          g.toBytesBE(g.fromBytesBE(ab), b.length),
        );
        final e = bytes(b.length);
        f.powSecret(r, fa, e);
        expect(
          bigIntFromBytes(f.toBytesBE(r, b.length)),
          a.modPow(bigIntFromBytes(e), m),
        );
        f.pow(r, fa, BigInt.from(65537));
        expect(
          bigIntFromBytes(f.toBytesBE(r, b.length)),
          a.modPow(BigInt.from(65537), m),
        );
        // inv by Fermat: a^(m−2), whether or not m is prime.
        f.inv(r, fa);
        expect(
          bigIntFromBytes(f.toBytesBE(r, b.length)),
          a.modPow(m - BigInt.two, m),
        );
      }
    });
  }

  test('CtModField.secret rejects even moduli and moduli below 3', () {
    expect(() => CtModField.secret([0x10, 0x00]), throwsArgumentError);
    expect(() => CtModField.secret([0, 1]), throwsArgumentError);
    expect(CtModField.secret([0, 3]).modulus, BigInt.from(3));
  });
}
