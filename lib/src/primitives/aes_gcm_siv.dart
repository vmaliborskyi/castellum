// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// AES-GCM-SIV (RFC 8452): nonce-misuse-resistant authenticated
/// encryption with AES-128 or AES-256.
///
/// If a nonce is repeated, the only thing revealed is whether two messages
/// (with their associated data) are identical; GCM in the same situation
/// loses both confidentiality and authenticity. It is the default AEAD of
/// the safe API.
///
/// Constant time: AES is the bitsliced engine, POLYVAL is computed bit by
/// bit with masks (no tables, no secret-dependent branches), the tag is
/// compared without early exit, and on failure no plaintext is returned.
library src.primitives.aes_gcm_siv;

import 'dart:typed_data';

import '../cipher/aead.dart' show AuthenticationFailed;
import '../cipher/aes.dart';

/// POLYVAL over GF(2^128) with x^128 + x^127 + x^126 + x^121 + 1 (RFC 8452,
/// section 3), in constant time. State and key are four 32-bit words,
/// little-endian.
class Polyval {
  final Uint32List _h = Uint32List(4);
  final Uint32List _s = Uint32List(4);
  final Uint32List _x = Uint32List(4);

  Polyval(Uint8List key) {
    if (key.length != 16) throw ArgumentError('POLYVAL key must be 16 bytes');
    _load(_h, key, 0);
  }

  static void _load(Uint32List w, List<int> b, int off) {
    for (var i = 0; i < 4; i++) {
      w[i] =
          b[off + 4 * i] |
          (b[off + 4 * i + 1] << 8) |
          (b[off + 4 * i + 2] << 16) |
          ((b[off + 4 * i + 3] << 24) & 0xffffffff);
    }
  }

  /// Absorbs one 16-byte block from [b] at [off].
  void updateBlock(List<int> b, int off) {
    _load(_x, b, off);
    for (var i = 0; i < 4; i++) {
      _s[i] ^= _x[i];
    }
    _dot();
  }

  /// Absorbs [data] padded with zeros to a multiple of 16 bytes.
  void updatePadded(Uint8List data) {
    var i = 0;
    for (; i + 16 <= data.length; i += 16) {
      updateBlock(data, i);
    }
    if (i < data.length) {
      final last = Uint8List(16)..setRange(0, data.length - i, data, i);
      updateBlock(last, 0);
    }
  }

  // s = s · h · x^-128: for each bit of h (low to high), add s·bit to the
  // accumulator, then divide the accumulator by x.
  void _dot() {
    var a0 = 0, a1 = 0, a2 = 0, a3 = 0;
    final s0 = _s[0], s1 = _s[1], s2 = _s[2], s3 = _s[3];
    for (var i = 0; i < 128; i++) {
      final bit = (_h[i >> 5] >> (i & 31)) & 1;
      final m = (-bit) & 0xffffffff;
      a0 ^= s0 & m;
      a1 ^= s1 & m;
      a2 ^= s2 & m;
      a3 ^= s3 & m;
      // divide by x: if bit 0 is set, add P first (clears bit 0, sets the
      // x^128 term, which becomes bit 127 after the shift).
      final c = (-(a0 & 1)) & 0xffffffff;
      a0 = ((a0 >> 1) | ((a1 & 1) << 31)) & 0xffffffff;
      a1 = ((a1 >> 1) | ((a2 & 1) << 31)) & 0xffffffff;
      a2 = ((a2 >> 1) | ((a3 & 1) << 31)) & 0xffffffff;
      a3 = (a3 >> 1) & 0xffffffff;
      // P without x^0, shifted right by one: x^120 + x^125 + x^126 + x^127.
      a3 ^= c & 0xe1000000;
    }
    _s[0] = a0;
    _s[1] = a1;
    _s[2] = a2;
    _s[3] = a3;
  }

  /// The current value (16 bytes, little-endian).
  Uint8List digest() {
    final out = Uint8List(16);
    for (var i = 0; i < 4; i++) {
      out[4 * i] = _s[i] & 0xff;
      out[4 * i + 1] = (_s[i] >> 8) & 0xff;
      out[4 * i + 2] = (_s[i] >> 16) & 0xff;
      out[4 * i + 3] = (_s[i] >> 24) & 0xff;
    }
    return out;
  }

  void destroy() {
    _h.fillRange(0, 4, 0);
    _s.fillRange(0, 4, 0);
    _x.fillRange(0, 4, 0);
  }
}

/// AEAD_AES_128_GCM_SIV and AEAD_AES_256_GCM_SIV (RFC 8452).
///
/// Ciphertext = encrypted message || 16-byte tag. Keys of 16 or 32 bytes,
/// nonces of 12 bytes. Plaintext and associated data up to 2^36 bytes.
class AesGcmSiv {
  static const nonceLength = 12;
  static const tagLength = 16;

  final Uint8List _key;

  AesGcmSiv(Uint8List key) : _key = Uint8List.fromList(key) {
    if (key.length != 16 && key.length != 32) {
      throw ArgumentError('AES-GCM-SIV key must be 16 or 32 bytes');
    }
  }

  static Aes _aes(Uint8List key) => Aes(key);

  (Uint8List auth, Uint8List enc) _deriveKeys(Uint8List nonce) {
    final aes = _aes(_key);
    final blocks = _key.length == 16 ? 4 : 6;
    final out = Uint8List(8 * blocks);
    final input = Uint8List(16)..setRange(4, 16, nonce);
    final tmp = Uint8List(16);
    for (var i = 0; i < blocks; i++) {
      input[0] = i;
      aes.encryptBlock(input, 0, tmp, 0);
      out.setRange(8 * i, 8 * i + 8, tmp);
    }
    tmp.fillRange(0, 16, 0);
    return (Uint8List.sublistView(out, 0, 16), Uint8List.sublistView(out, 16));
  }

  static void _checkLengths(Uint8List nonce, Uint8List data, Uint8List aad) {
    if (nonce.length != nonceLength) {
      throw ArgumentError('AES-GCM-SIV nonce must be 12 bytes');
    }
    // 2^36 bytes, built without a 64-bit literal.
    final max = (1 << 18) * (1 << 18);
    if (data.length > max + tagLength || aad.length > max) {
      throw ArgumentError('AES-GCM-SIV input too long');
    }
  }

  Uint8List _tag(
    Uint8List authKey,
    Aes enc,
    Uint8List nonce,
    Uint8List aad,
    Uint8List plaintext,
  ) {
    final p = Polyval(authKey)
      ..updatePadded(aad)
      ..updatePadded(plaintext);
    final lengths = Uint8List(16);
    final bd = ByteData.sublistView(lengths);
    // bit lengths, 64-bit little-endian; values < 2^39 fit in two words.
    void put(int off, int bits) {
      bd.setUint32(off, bits % 0x100000000, Endian.little);
      bd.setUint32(off + 4, bits ~/ 0x100000000, Endian.little);
    }

    put(0, aad.length * 8);
    put(8, plaintext.length * 8);
    p.updateBlock(lengths, 0);
    final s = p.digest();
    p.destroy();
    for (var i = 0; i < 12; i++) {
      s[i] ^= nonce[i];
    }
    s[15] &= 0x7f;
    final tag = Uint8List(16);
    enc.encryptBlock(s, 0, tag, 0);
    return tag;
  }

  // CTR with the tag as the initial block, top bit set, and a 32-bit
  // little-endian counter in its first four bytes (RFC 8452, 4); eight
  // counter blocks per call to the cipher.
  static void _ctr(Aes enc, Uint8List tag, Uint8List input, Uint8List output) {
    const chunk = 8;
    final ctr = Uint8List(16 * chunk);
    final bd = ByteData.sublistView(ctr);
    for (var k = 0; k < chunk; k++) {
      ctr
        ..setRange(16 * k, 16 * k + 16, tag)
        ..[16 * k + 15] |= 0x80;
    }
    var counter = ByteData.sublistView(tag).getUint32(0, Endian.little);
    final ks = Uint8List(16 * chunk);
    for (var i = 0; i < input.length; i += 16 * chunk) {
      final left = input.length - i;
      final n = left < 16 * chunk ? left : 16 * chunk;
      final blocks = (n + 15) >> 4;
      for (var k = 0; k < blocks; k++) {
        bd.setUint32(16 * k, counter, Endian.little);
        counter = (counter + 1) & 0xffffffff;
      }
      enc.encryptBlocks(ctr, 0, ks, 0, blocks);
      for (var j = 0; j < n; j++) {
        output[i + j] = input[i + j] ^ ks[j];
      }
    }
    ks.fillRange(0, ks.length, 0);
    ctr.fillRange(0, ctr.length, 0);
  }

  /// Encrypts [plaintext] with [nonce] and optional [aad].
  Uint8List encrypt(Uint8List nonce, Uint8List plaintext, {Uint8List? aad}) {
    final ad = aad ?? Uint8List(0);
    _checkLengths(nonce, plaintext, ad);
    final (authKey, encKey) = _deriveKeys(nonce);
    final enc = _aes(encKey);
    final tag = _tag(authKey, enc, nonce, ad, plaintext);
    final out = Uint8List(plaintext.length + tagLength);
    _ctr(enc, tag, plaintext, Uint8List.sublistView(out, 0, plaintext.length));
    out.setRange(plaintext.length, out.length, tag);
    authKey.fillRange(0, authKey.length, 0);
    encKey.fillRange(0, encKey.length, 0);
    return out;
  }

  /// Decrypts and authenticates; throws [AuthenticationFailed] if the
  /// ciphertext, nonce, associated data or key do not match.
  Uint8List decrypt(Uint8List nonce, Uint8List ciphertext, {Uint8List? aad}) {
    final ad = aad ?? Uint8List(0);
    _checkLengths(nonce, ciphertext, ad);
    if (ciphertext.length < tagLength) {
      throw const AuthenticationFailed();
    }
    final (authKey, encKey) = _deriveKeys(nonce);
    final enc = _aes(encKey);
    final n = ciphertext.length - tagLength;
    final tag = Uint8List.fromList(Uint8List.sublistView(ciphertext, n));
    final plain = Uint8List(n);
    _ctr(enc, tag, Uint8List.sublistView(ciphertext, 0, n), plain);
    final expected = _tag(authKey, enc, nonce, ad, plain);
    var diff = 0;
    for (var i = 0; i < tagLength; i++) {
      diff |= expected[i] ^ tag[i];
    }
    authKey.fillRange(0, authKey.length, 0);
    encKey.fillRange(0, encKey.length, 0);
    if (diff != 0) {
      plain.fillRange(0, n, 0);
      throw const AuthenticationFailed();
    }
    return plain;
  }

  /// Overwrites the key with zeros.
  void destroy() => _key.fillRange(0, _key.length, 0);
}
