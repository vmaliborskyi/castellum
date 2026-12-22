// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Our AES (FIPS 197 appendix C, both directions; many blocks at once),
/// AES-CBC with PKCS #7 (every bad padding refused the same way) and SHA-1
/// (FIPS 180-4 examples).
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:castellum/src/cipher/aead.dart' show AuthenticationFailed;
import 'package:castellum/src/cipher/aes.dart';
import 'package:castellum/src/cipher/cbc.dart';
import 'package:castellum/src/hash/hash.dart';
import 'package:castellum/src/hash/sha1.dart';
import 'package:test/test.dart';

Uint8List _h(String s) => Uint8List.fromList([
  for (var i = 0; i < s.length; i += 2)
    int.parse(s.substring(i, i + 2), radix: 16),
]);
String _x(List<int> b) =>
    b.map((v) => v.toRadixString(16).padLeft(2, '0')).join();

void main() {
  final rnd = Random(197);
  Uint8List bytes(int n) =>
      Uint8List.fromList(List.generate(n, (_) => rnd.nextInt(256)));

  test('AES: FIPS 197 appendix C', () {
    final pt = _h('00112233445566778899aabbccddeeff');
    for (final (k, ct) in [
      ('000102030405060708090a0b0c0d0e0f', '69c4e0d86a7b0430d8cdb78070b4c55a'),
      (
        '000102030405060708090a0b0c0d0e0f1011121314151617',
        'dda97ca4864cdfe06eaf70a0ec0d7191',
      ),
      (
        '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
        '8ea2b7ca516745bfeafc49904b496089',
      ),
    ]) {
      final a = Aes(_h(k));
      final out = Uint8List(16);
      a.encryptBlock(pt, 0, out, 0);
      expect(_x(out), ct);
      a.decryptBlock(out, 0, out, 0);
      expect(_x(out), _x(pt));
    }
    expect(() => Aes(Uint8List(20)), throwsArgumentError);
  });

  test('AES: many blocks at once = one at a time, in place too', () {
    for (var i = 0; i < 40; i++) {
      final aes = Aes(bytes([16, 24, 32][i % 3]));
      final n = i % 9; // 0..8 blocks, odd and even counts
      final data = bytes(16 * n);
      final one = Uint8List(16 * n), many = Uint8List(16 * n);
      for (var k = 0; k < n; k++) {
        aes.encryptBlock(data, 16 * k, one, 16 * k);
      }
      aes.encryptBlocks(data, 0, many, 0, n);
      expect(many, one);
      final inPlace = Uint8List.fromList(many);
      aes.decryptBlocks(inPlace, 0, inPlace, 0, n);
      expect(inPlace, data);
    }
  });

  test('AES-CBC: every bad padding gives the same error', () {
    final key = bytes(32), iv = bytes(16);
    // Ciphertexts whose last plaintext block ends in a chosen byte pattern.
    Uint8List withLast(List<int> tail) {
      final p = bytes(32)..setRange(32 - tail.length, 32, tail);
      // Encrypt without padding: CBC by hand with our AES.
      final aes = Aes(key);
      final out = Uint8List(32);
      final x = Uint8List.fromList(iv);
      for (var off = 0; off < 32; off += 16) {
        for (var i = 0; i < 16; i++) {
          x[i] ^= p[off + i];
        }
        aes.encryptBlock(x, 0, out, off);
        x.setRange(0, 16, out, off);
      }
      return out;
    }

    for (final tail in [
      [0],
      [17],
      [0xff],
      [3, 3, 2],
      [1, 2],
      [5, 5, 5, 5],
      List.filled(16, 15)..[1] = 14,
    ]) {
      expect(
        () => aesCbcDecrypt(key, iv, withLast(tail)),
        throwsA(isA<AuthenticationFailed>()),
        reason: '$tail',
      );
    }
    for (final tail in [
      [1],
      [2, 2],
      List.filled(16, 16),
    ]) {
      expect(aesCbcDecrypt(key, iv, withLast(tail)).length, 32 - tail.last);
    }
    expect(
      () => aesCbcDecrypt(key, iv, Uint8List(15)),
      throwsA(isA<AuthenticationFailed>()),
    );
    expect(
      () => aesCbcDecrypt(key, iv, Uint8List(0)),
      throwsA(isA<AuthenticationFailed>()),
    );
  });

  test('SHA-1: FIPS 180-4 examples', () {
    expect(
      _x(Sha1.sha1.digest(ascii.encode('abc'))),
      'a9993e364706816aba3e25717850c26c9cd0d89d',
    );
    expect(
      _x(
        Sha1.sha1.digest(
          ascii.encode(
            'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq',
          ),
        ),
      ),
      '84983e441c3bd26ebaae4aa1f95129e5e54670f1',
    );
  });
}
