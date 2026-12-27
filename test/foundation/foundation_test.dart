// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Tests of lib/src/foundation against independent references (BigInt
/// arithmetic, byte-by-byte definitions), on every platform: the word
/// helpers must give the same results under dart2js as on the VM.
library;

import 'dart:math';
import 'dart:typed_data';

import 'package:castellum/src/foundation/big_int.dart';
import 'package:castellum/src/foundation/bytes.dart';
import 'package:castellum/src/foundation/os_random.dart';
import 'package:castellum/src/foundation/platform.dart';
import 'package:castellum/src/foundation/word32.dart';
import 'package:test/test.dart';

final _m32 = BigInt.from(0xffffffff);

int _refRotl(int x, int n) {
  final b = BigInt.from(x);
  return (((b << n) | (b >> (32 - n))) & _m32).toInt();
}

void main() {
  final rnd = Random(42);
  int word() => rnd.nextInt(0x10000) * 0x10000 + rnd.nextInt(0x10000);
  final edge = [0, 1, 0x7fffffff, 0x80000000, 0xffffffff, 0x12345678];

  test('wideInt matches the platform', () {
    expect(wideInt, !identical(1, 1.0));
  });

  test('32-bit words: load and store in both byte orders', () {
    final b = Uint8List.fromList([0xde, 0xad, 0xbe, 0xef, 0x01]);
    expect(load32BE(b, 0), 0xdeadbeef);
    expect(load32LE(b, 0), 0xefbeadde);
    expect(load32BE(b, 1), 0xadbeef01);
    for (final w in [...edge, for (var i = 0; i < 200; i++) word()]) {
      final o = Uint8List(4);
      store32BE(o, 0, w);
      expect(o, [w >>> 24, (w >>> 16) & 0xff, (w >>> 8) & 0xff, w & 0xff]);
      expect(load32BE(o, 0), w);
      store32LE(o, 0, w);
      expect(o, [w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, w >>> 24]);
      expect(load32LE(o, 0), w);
    }
  });

  test('32-bit words: add and rotate', () {
    final ws = [...edge, for (var i = 0; i < 300; i++) word()];
    for (final a in ws) {
      for (final b in ws.take(20)) {
        expect(add32(a, b), ((BigInt.from(a) + BigInt.from(b)) & _m32).toInt());
      }
      for (var n = 1; n < 32; n++) {
        final l = rotl32(a, n);
        expect(l, _refRotl(a, n), reason: 'rotl $a $n');
        expect(rotr32(l, n), a, reason: 'rotr $a $n');
        expect(l >= 0 && l <= 0xffffffff, isTrue);
      }
    }
  });

  test('concat, xor', () {
    expect(
      concatBytes([
        [1, 2],
        [],
        [3],
      ]),
      [1, 2, 3],
    );
    expect(xorBytes([1, 2, 0xff], [3, 2, 0x0f]), [2, 0, 0xf0]);
    expect(() => xorBytes([1], [1, 2]), throwsArgumentError);
  });

  test('constant-time equality and selection', () {
    expect(ctEquals([], []), isTrue);
    expect(ctEquals([1, 2, 3], [1, 2, 3]), isTrue);
    expect(ctEquals([1, 2, 3], [1, 2, 4]), isFalse);
    expect(ctEquals([1, 2, 3], [0, 2, 3]), isFalse);
    expect(ctEquals([1, 2], [1, 2, 3]), isFalse);
    expect(ctSelect(1, [1, 2], [3, 4]), [1, 2]);
    expect(ctSelect(0, [1, 2], [3, 4]), [3, 4]);
    for (var a = 0; a < 70000; a += 997) {
      for (final b in [0, 1, a, a + 1, 65535]) {
        if (a > 65535 || b > 65535) continue;
        expect(ctEqualInt(a, b), a == b ? 1 : 0, reason: '$a $b');
      }
    }
    final z = Uint8List.fromList([1, 2, 3]);
    zeroize(z);
    expect(z, [0, 0, 0]);
  });

  test('sign bit, shifts and exact high/low parts (no ~/ or %)', () {
    final rnd = Random(7);
    // ctIsNegative: every edge of -2^31 .. 2^31 - 1, and random values.
    final edges = <int>[
      -2147483648, -2147483647, -65536, -256, -255, -1, 0, 1, 255, 256, //
      65535, 2147483646, 2147483647,
    ];
    for (final x in edges) {
      expect(ctIsNegative(x), x < 0 ? 1 : 0, reason: '$x');
    }
    for (var i = 0; i < 20000; i++) {
      // Literals, not 1 << 32: shifts are 32-bit under dart2js.
      final x = rnd.nextInt(4294967296) - 2147483648;
      expect(ctIsNegative(x), x < 0 ? 1 : 0, reason: '$x');
    }
    // ctShr on 0 .. 2^31 - 1.
    for (final x in [0, 1, 255, 256, 0x7fffffff, 0x40000000]) {
      for (var k = 0; k < 31; k++) {
        expect(ctShr(x, k), x >> k, reason: '$x >> $k');
      }
    }
    // lo32 / hi32 / shrExact on 0 .. 2^53 - 1, against BigInt.
    final two53 = BigInt.two.pow(53);
    final values = <BigInt>[
      BigInt.zero,
      BigInt.one,
      BigInt.from(0xffffffff),
      BigInt.from(0x100000000),
      BigInt.from(0x1ffffffff),
      two53 - BigInt.one,
      for (var i = 0; i < 5000; i++)
        BigInt.from(rnd.nextInt(1 << 26)) * BigInt.from(1 << 27) +
            BigInt.from(rnd.nextInt(1 << 27)),
    ];
    for (final b in values) {
      final x = b.toInt();
      expect(lo32(x), (b & _m32).toInt(), reason: 'lo32 $b');
      expect(hi32(x), (b >> 32).toInt(), reason: 'hi32 $b');
      for (final bits in [8, 13, 16, 24, 26]) {
        expect(
          shrExact(x, bits, 1 << bits),
          (b >> bits).toInt(),
          reason: 'shrExact $b $bits',
        );
      }
    }
  });

  test('BigInt boundary', () {
    expect(bigIntFromBytes([]), BigInt.zero);
    expect(bigIntFromBytes([0, 0, 1, 0]), BigInt.from(256));
    expect(bigIntToBytes(BigInt.zero), [0]);
    expect(bigIntToBytes(BigInt.from(256)), [1, 0]);
    expect(bigIntToBytes(BigInt.from(256), 4), [0, 0, 1, 0]);
    expect(() => bigIntToBytes(BigInt.from(65536), 2), throwsArgumentError);
    expect(() => bigIntToBytes(BigInt.from(-1)), throwsArgumentError);
    for (var i = 0; i < 200; i++) {
      final len = 1 + rnd.nextInt(600);
      final bytes = Uint8List.fromList(
        List.generate(len, (_) => rnd.nextInt(256)),
      );
      final x = bigIntFromBytes(bytes);
      var ref = BigInt.zero;
      for (final b in bytes) {
        ref = (ref << 8) | BigInt.from(b);
      }
      expect(x, ref);
      expect(bigIntToBytes(x, len), bytes);
    }
  });

  test('OS random', () {
    expect(osRandomBytes(0), isEmpty);
    for (final n in [1, 3, 4, 5, 31, 32, 33, 1000]) {
      expect(osRandomBytes(n).length, n);
    }
    final a = osRandomBytes(32), b = osRandomBytes(32);
    expect(ctEquals(a, b), isFalse);
    // Every byte value appears in 64 KiB (fails with probability < 2^-300).
    final seen = List.filled(256, false);
    for (final v in osRandomBytes(65536)) {
      seen[v] = true;
    }
    expect(seen.every((s) => s), isTrue);
    expect(() => osRandomBytes(-1), throwsArgumentError);
  });
}
