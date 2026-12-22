// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// AES-GCM (NIST SP 800-38D) as a one-shot primitive, in constant time:
/// the bitsliced AES engine and GHASH computed through the constant-time
/// POLYVAL of RFC 8452 (GHASH(H, X) = rev(POLYVAL(mulX(rev(H)), rev(X)))).
/// Tags are 128 bits only.
library src.primitives.aes_gcm;

import 'dart:typed_data';

import '../cipher/aead.dart' show AuthenticationFailed;
import '../cipher/aes.dart';
import 'aes_gcm_siv.dart';

Uint8List _rev(List<int> b, [int off = 0]) =>
    Uint8List.fromList([for (var i = 15; i >= 0; i--) b[off + i]]);

/// GHASH (SP 800-38D) in constant time, built on [Polyval].
class Ghash {
  final Polyval _p;

  Ghash(Uint8List h) : _p = Polyval(_mulX(_rev(h)));

  // v·x in POLYVAL's representation (little-endian bits).
  static Uint8List _mulX(Uint8List v) {
    final out = Uint8List(16);
    var carry = 0;
    for (var i = 0; i < 16; i++) {
      final b = v[i];
      out[i] = ((b << 1) | carry) & 0xff;
      carry = b >> 7;
    }
    // reduce x^128 = x^127 + x^126 + x^121 + 1, in constant time
    final m = -carry & 0xff;
    out[0] ^= 0x01 & m;
    out[15] ^= 0xc2 & m; // bits 121, 126, 127
    return out;
  }

  void updateBlock(List<int> b, int off) => _p.updateBlock(_rev(b, off), 0);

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

  Uint8List digest() => _rev(_p.digest());

  void destroy() => _p.destroy();
}

/// AES-GCM with 16-, 24- or 32-byte keys; ciphertext = encrypted message
/// || 16-byte tag. Nonces of any non-zero length (12 bytes recommended).
class AesGcm {
  static const tagLength = 16;
  final Aes _aes;
  final Uint8List _h = Uint8List(16);

  AesGcm(Uint8List key) : _aes = Aes(key) {
    _aes.encryptBlock(Uint8List(16), 0, _h, 0);
  }

  Uint8List _j0(Uint8List nonce) {
    if (nonce.isEmpty) throw ArgumentError('empty nonce');
    if (nonce.length == 12) {
      return Uint8List(16)
        ..setRange(0, 12, nonce)
        ..[15] = 1;
    }
    final g = Ghash(_h)..updatePadded(nonce);
    final len = Uint8List(16);
    ByteData.sublistView(len)
      ..setUint32(8, (nonce.length * 8) ~/ 0x100000000)
      ..setUint32(12, (nonce.length * 8) % 0x100000000);
    g.updateBlock(len, 0);
    return g.digest();
  }

  // CTR with a 32-bit big-endian counter (SP 800-38D, 6.5), eight counter
  // blocks per call to the cipher, which encrypts them two at a time.
  void _ctr(Uint8List j0, Uint8List input, Uint8List output) {
    const chunk = 8;
    final ctr = Uint8List(16 * chunk);
    final bd = ByteData.sublistView(ctr);
    for (var k = 0; k < chunk; k++) {
      ctr.setRange(16 * k, 16 * k + 12, j0);
    }
    var counter = ByteData.sublistView(j0).getUint32(12);
    final ks = Uint8List(16 * chunk);
    for (var i = 0; i < input.length; i += 16 * chunk) {
      final left = input.length - i;
      final n = left < 16 * chunk ? left : 16 * chunk;
      final blocks = (n + 15) >> 4;
      for (var k = 0; k < blocks; k++) {
        counter = (counter + 1) & 0xffffffff;
        bd.setUint32(16 * k + 12, counter);
      }
      _aes.encryptBlocks(ctr, 0, ks, 0, blocks);
      for (var j = 0; j < n; j++) {
        output[i + j] = input[i + j] ^ ks[j];
      }
    }
    ks.fillRange(0, ks.length, 0);
  }

  Uint8List _tag(Uint8List j0, Uint8List aad, Uint8List c) {
    final g = Ghash(_h)
      ..updatePadded(aad)
      ..updatePadded(c);
    final len = Uint8List(16);
    ByteData.sublistView(len)
      ..setUint32(0, (aad.length * 8) ~/ 0x100000000)
      ..setUint32(4, (aad.length * 8) % 0x100000000)
      ..setUint32(8, (c.length * 8) ~/ 0x100000000)
      ..setUint32(12, (c.length * 8) % 0x100000000);
    g.updateBlock(len, 0);
    final s = g.digest();
    g.destroy();
    final e = Uint8List(16);
    _aes.encryptBlock(j0, 0, e, 0);
    for (var i = 0; i < 16; i++) {
      s[i] ^= e[i];
    }
    return s;
  }

  static void _checkLength(int n) {
    // 2^36 - 32 bytes of plaintext per nonce (SP 800-38D).
    if (n > (1 << 18) * (1 << 18) - 32) {
      throw ArgumentError('AES-GCM message too long');
    }
  }

  Uint8List encrypt(Uint8List nonce, Uint8List plaintext, {Uint8List? aad}) {
    _checkLength(plaintext.length);
    final j0 = _j0(nonce);
    final out = Uint8List(plaintext.length + tagLength);
    final c = Uint8List.sublistView(out, 0, plaintext.length);
    _ctr(j0, plaintext, c);
    out.setRange(
      plaintext.length,
      out.length,
      _tag(j0, aad ?? Uint8List(0), c),
    );
    return out;
  }

  /// Throws [AuthenticationFailed] if authentication fails; no
  /// plaintext is computed before the tag is checked.
  Uint8List decrypt(Uint8List nonce, Uint8List ciphertext, {Uint8List? aad}) {
    if (ciphertext.length < tagLength) {
      throw const AuthenticationFailed();
    }
    final n = ciphertext.length - tagLength;
    _checkLength(n);
    final j0 = _j0(nonce);
    final c = Uint8List.sublistView(ciphertext, 0, n);
    final expected = _tag(j0, aad ?? Uint8List(0), c);
    var diff = 0;
    for (var i = 0; i < tagLength; i++) {
      diff |= expected[i] ^ ciphertext[n + i];
    }
    if (diff != 0) throw const AuthenticationFailed();
    final out = Uint8List(n);
    _ctr(j0, c, out);
    return out;
  }

  void destroy() {
    _h.fillRange(0, 16, 0);
    _aes.destroy();
  }
}
