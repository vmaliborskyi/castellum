// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// scrypt (RFC 7914), written from the RFC: PBKDF2-HMAC-SHA-256 around
/// ROMix with BlockMix over Salsa20/8 on 32-bit words (the same code on
/// every platform). ROMix reads memory at positions that depend on the
/// password, by design of scrypt; prefer Argon2id for new passwords.
library;

import 'dart:typed_data';

import '../foundation/bytes.dart';
import '../foundation/word32.dart';
import '../hash/kdf.dart';
import '../hash/sha256.dart';

/// scrypt of [password] with [salt]: cost [n] (a power of two, 2 .. 2^32
/// as far as memory allows), block size [r], parallelism [p], [length]
/// bytes. Uses 128 · n · r bytes of memory.
Uint8List scrypt(
  List<int> password,
  List<int> salt, {
  required int n,
  required int r,
  required int p,
  required int length,
}) {
  if (n < 2 || n & (n - 1) != 0) {
    throw ArgumentError('scrypt N must be a power of two, 2 or more');
  }
  if (r < 1 || p < 1) throw ArgumentError('scrypt r and p must be 1 or more');
  // RFC 7914, 2: p ≤ (2^32 − 1) · 32 / (128 · r), and the length bound.
  if (p * r > 0x3fffffff) throw ArgumentError('scrypt p · r too large');
  if (length < 1) throw ArgumentError('scrypt output must be 1 byte or more');
  final pw = Uint8List.fromList(password);
  final b = pbkdf2(Sha256.sha256, pw, salt, 1, p * 128 * r);
  final words = 32 * r;
  final x = Uint32List(words);
  final v = Uint32List(words * n);
  final y = Uint32List(words);
  final t = Uint32List(16);
  try {
    for (var i = 0; i < p; i++) {
      final off = 128 * r * i;
      for (var k = 0; k < words; k++) {
        x[k] = load32LE(b, off + 4 * k);
      }
      _roMix(x, v, y, t, r, n);
      for (var k = 0; k < words; k++) {
        store32LE(b, off + 4 * k, x[k]);
      }
    }
    return pbkdf2(Sha256.sha256, pw, b, 1, length);
  } finally {
    zeroize(pw);
    zeroize(b);
    x.fillRange(0, x.length, 0);
    v.fillRange(0, v.length, 0);
    y.fillRange(0, y.length, 0);
    t.fillRange(0, 16, 0);
  }
}

// RFC 7914, 5: scryptROMix.
void _roMix(
  Uint32List x,
  Uint32List v,
  Uint32List y,
  Uint32List t,
  int r,
  int n,
) {
  final words = 32 * r;
  for (var i = 0; i < n; i++) {
    v.setRange(words * i, words * (i + 1), x);
    _blockMix(x, y, t, r);
  }
  for (var i = 0; i < n; i++) {
    // Integerify: the first word of the last 64-byte block, mod N (N is a
    // power of two below 2^32 here, so the low word is enough).
    final j = x[words - 16] & (n - 1);
    final o = words * j;
    for (var k = 0; k < words; k++) {
      x[k] ^= v[o + k];
    }
    _blockMix(x, y, t, r);
  }
}

// RFC 7914, 4: scryptBlockMix; [x] in place, [y] scratch.
void _blockMix(Uint32List b, Uint32List y, Uint32List t, int r) {
  final words = 32 * r;
  // X = B[2r − 1]
  for (var k = 0; k < 16; k++) {
    t[k] = b[words - 16 + k];
  }
  for (var i = 0; i < 2 * r; i++) {
    for (var k = 0; k < 16; k++) {
      t[k] ^= b[16 * i + k];
    }
    _salsa20_8(t);
    // Y_i, written straight to its place in B' = (Y_0, Y_2, …, Y_1, Y_3, …)
    final dst = 16 * ((i >> 1) + (i & 1) * r);
    y.setRange(dst, dst + 16, t);
  }
  b.setAll(0, y);
}

// RFC 7914, 3: Salsa20/8 core.
void _salsa20_8(Uint32List b) {
  var x0 = b[0], x1 = b[1], x2 = b[2], x3 = b[3];
  var x4 = b[4], x5 = b[5], x6 = b[6], x7 = b[7];
  var x8 = b[8], x9 = b[9], x10 = b[10], x11 = b[11];
  var x12 = b[12], x13 = b[13], x14 = b[14], x15 = b[15];
  for (var i = 0; i < 8; i += 2) {
    x4 ^= rotl32(add32(x0, x12), 7);
    x8 ^= rotl32(add32(x4, x0), 9);
    x12 ^= rotl32(add32(x8, x4), 13);
    x0 ^= rotl32(add32(x12, x8), 18);
    x9 ^= rotl32(add32(x5, x1), 7);
    x13 ^= rotl32(add32(x9, x5), 9);
    x1 ^= rotl32(add32(x13, x9), 13);
    x5 ^= rotl32(add32(x1, x13), 18);
    x14 ^= rotl32(add32(x10, x6), 7);
    x2 ^= rotl32(add32(x14, x10), 9);
    x6 ^= rotl32(add32(x2, x14), 13);
    x10 ^= rotl32(add32(x6, x2), 18);
    x3 ^= rotl32(add32(x15, x11), 7);
    x7 ^= rotl32(add32(x3, x15), 9);
    x11 ^= rotl32(add32(x7, x3), 13);
    x15 ^= rotl32(add32(x11, x7), 18);
    x1 ^= rotl32(add32(x0, x3), 7);
    x2 ^= rotl32(add32(x1, x0), 9);
    x3 ^= rotl32(add32(x2, x1), 13);
    x0 ^= rotl32(add32(x3, x2), 18);
    x6 ^= rotl32(add32(x5, x4), 7);
    x7 ^= rotl32(add32(x6, x5), 9);
    x4 ^= rotl32(add32(x7, x6), 13);
    x5 ^= rotl32(add32(x4, x7), 18);
    x11 ^= rotl32(add32(x10, x9), 7);
    x8 ^= rotl32(add32(x11, x10), 9);
    x9 ^= rotl32(add32(x8, x11), 13);
    x10 ^= rotl32(add32(x9, x8), 18);
    x12 ^= rotl32(add32(x15, x14), 7);
    x13 ^= rotl32(add32(x12, x15), 9);
    x14 ^= rotl32(add32(x13, x12), 13);
    x15 ^= rotl32(add32(x14, x13), 18);
  }
  b[0] = add32(b[0], x0);
  b[1] = add32(b[1], x1);
  b[2] = add32(b[2], x2);
  b[3] = add32(b[3], x3);
  b[4] = add32(b[4], x4);
  b[5] = add32(b[5], x5);
  b[6] = add32(b[6], x6);
  b[7] = add32(b[7], x7);
  b[8] = add32(b[8], x8);
  b[9] = add32(b[9], x9);
  b[10] = add32(b[10], x10);
  b[11] = add32(b[11], x11);
  b[12] = add32(b[12], x12);
  b[13] = add32(b[13], x13);
  b[14] = add32(b[14], x14);
  b[15] = add32(b[15], x15);
}
