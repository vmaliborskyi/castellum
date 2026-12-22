// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// ChaCha20 (RFC 8439, sections 2.1 to 2.4) and HChaCha20
/// (draft-irtf-cfrg-xchacha, section 2.2), on 32-bit words.
library;

import 'dart:typed_data';

import '../foundation/bytes.dart';
import '../foundation/word32.dart';

/// "expand 32-byte k" (RFC 8439, 2.3).
const List<int> _sigma = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

// 20 rounds = 10 double rounds of the quarter round (RFC 8439, 2.1 and 2.3).
void _rounds(Uint32List x) {
  void qr(int a, int b, int c, int d) {
    x[a] = add32(x[a], x[b]);
    x[d] = rotl32(x[d] ^ x[a], 16);
    x[c] = add32(x[c], x[d]);
    x[b] = rotl32(x[b] ^ x[c], 12);
    x[a] = add32(x[a], x[b]);
    x[d] = rotl32(x[d] ^ x[a], 8);
    x[c] = add32(x[c], x[d]);
    x[b] = rotl32(x[b] ^ x[c], 7);
  }

  for (var i = 0; i < 10; i++) {
    qr(0, 4, 8, 12);
    qr(1, 5, 9, 13);
    qr(2, 6, 10, 14);
    qr(3, 7, 11, 15);
    qr(0, 5, 10, 15);
    qr(1, 6, 11, 12);
    qr(2, 7, 8, 13);
    qr(3, 4, 9, 14);
  }
}

Uint32List _initial(List<int> key, int counter, List<int> nonce) {
  if (key.length != 32) throw ArgumentError('ChaCha20 key must be 32 bytes');
  if (nonce.length != 12) {
    throw ArgumentError('ChaCha20 nonce must be 12 bytes');
  }
  final s = Uint32List(16);
  s.setAll(0, _sigma);
  for (var i = 0; i < 8; i++) {
    s[4 + i] = load32LE(key, 4 * i);
  }
  s[12] = counter;
  for (var i = 0; i < 3; i++) {
    s[13 + i] = load32LE(nonce, 4 * i);
  }
  return s;
}

/// The 64-byte ChaCha20 block for [key], [counter] and [nonce] (RFC 8439,
/// 2.3).
Uint8List chacha20Block(List<int> key, int counter, List<int> nonce) {
  final s = _initial(key, counter, nonce);
  final x = Uint32List.fromList(s);
  _rounds(x);
  final out = Uint8List(64);
  for (var i = 0; i < 16; i++) {
    store32LE(out, 4 * i, add32(x[i], s[i]));
  }
  zeroize(s);
  zeroize(x);
  return out;
}

/// [data] XOR the ChaCha20 key stream from block [counter] (RFC 8439, 2.4).
/// At most 2^32 - counter blocks: the 32-bit counter must not wrap.
Uint8List chacha20Xor(
  List<int> key,
  List<int> nonce,
  List<int> data, {
  int counter = 0,
}) {
  final blocks = (data.length + 63) >> 6;
  if (counter < 0 || counter + blocks > 0x100000000) {
    throw ArgumentError('ChaCha20 counter would wrap');
  }
  final s = _initial(key, counter, nonce);
  final x = Uint32List(16);
  final ks = Uint8List(64);
  final out = Uint8List(data.length);
  for (var b = 0, pos = 0; b < blocks; b++, pos += 64) {
    x.setAll(0, s);
    _rounds(x);
    for (var i = 0; i < 16; i++) {
      store32LE(ks, 4 * i, add32(x[i], s[i]));
    }
    final n = data.length - pos < 64 ? data.length - pos : 64;
    for (var i = 0; i < n; i++) {
      out[pos + i] = (data[pos + i] ^ ks[i]) & 0xff;
    }
    s[12] = (s[12] + 1) & 0xffffffff;
  }
  zeroize(s);
  zeroize(x);
  zeroize(ks);
  return out;
}

/// HChaCha20 (draft-irtf-cfrg-xchacha-03, 2.2): a 32-byte subkey from
/// [key] and the first 16 bytes of an XChaCha20 nonce.
Uint8List hChaCha20(List<int> key, List<int> nonce16) {
  if (key.length != 32) throw ArgumentError('HChaCha20 key must be 32 bytes');
  if (nonce16.length != 16) {
    throw ArgumentError('HChaCha20 nonce must be 16 bytes');
  }
  final x = Uint32List(16);
  x.setAll(0, _sigma);
  for (var i = 0; i < 8; i++) {
    x[4 + i] = load32LE(key, 4 * i);
  }
  for (var i = 0; i < 4; i++) {
    x[12 + i] = load32LE(nonce16, 4 * i);
  }
  _rounds(x);
  final out = Uint8List(32);
  for (var i = 0; i < 4; i++) {
    store32LE(out, 4 * i, x[i]);
    store32LE(out, 16 + 4 * i, x[12 + i]);
  }
  zeroize(x);
  return out;
}
