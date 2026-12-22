// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// SHA-1 (FIPS 180-4, sections 5.3.1 and 6.1), only for reading old
/// encrypted PKCS#8 keys whose PBES2 uses HMAC-SHA1 (the PKCS #5 default).
/// SHA-1 is broken for collisions; HMAC-SHA1 as a PRF is not, but nothing
/// new is ever made with it, and the core does not offer it.
library;

import 'dart:typed_data';

import '../foundation/bytes.dart';
import '../foundation/word32.dart';
import 'hash.dart';

/// SHA-1, compatibility only.
final class Sha1 implements Hash {
  const Sha1._();
  static const sha1 = Sha1._();

  @override
  String get name => 'SHA-1';
  @override
  int get outputLength => 20;
  @override
  int get blockLength => 64;

  @override
  HashSink start() => _Sha1Sink(
    Uint32List.fromList([
      0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0, //
    ]),
  );
}

final class _Sha1Sink implements HashSink {
  final Uint32List _h;
  final Uint8List _buf = Uint8List(64);
  final Uint32List _w = Uint32List(80);
  int _bufLen = 0, _total = 0;
  bool _closed = false;
  _Sha1Sink(this._h);

  @override
  void add(List<int> data) {
    if (_closed) throw StateError('hash already closed');
    _total += data.length;
    for (var i = 0; i < data.length; i++) {
      _buf[_bufLen++] = data[i];
      if (_bufLen == 64) {
        _block();
        _bufLen = 0;
      }
    }
  }

  // FIPS 180-4, 6.1.2.
  void _block() {
    final w = _w;
    for (var t = 0; t < 16; t++) {
      w[t] = load32BE(_buf, 4 * t);
    }
    for (var t = 16; t < 80; t++) {
      w[t] = rotl32(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1);
    }
    var a = _h[0], b = _h[1], c = _h[2], d = _h[3], e = _h[4];
    for (var t = 0; t < 80; t++) {
      final int f, k;
      if (t < 20) {
        f = (b & c) ^ ((b ^ 0xffffffff) & d);
        k = 0x5a827999;
      } else if (t < 40) {
        f = b ^ c ^ d;
        k = 0x6ed9eba1;
      } else if (t < 60) {
        f = (b & c) ^ (b & d) ^ (c & d);
        k = 0x8f1bbcdc;
      } else {
        f = b ^ c ^ d;
        k = 0xca62c1d6;
      }
      final tmp = (rotl32(a, 5) + f + e + k + w[t]) & 0xffffffff;
      e = d;
      d = c;
      c = rotl32(b, 30);
      b = a;
      a = tmp;
    }
    _h[0] = add32(_h[0], a);
    _h[1] = add32(_h[1], b);
    _h[2] = add32(_h[2], c);
    _h[3] = add32(_h[3], d);
    _h[4] = add32(_h[4], e);
  }

  @override
  Uint8List close() {
    if (_closed) throw StateError('hash already closed');
    final hi = _total ~/ 0x20000000, lo = (_total % 0x20000000) * 8;
    final pad = Uint8List(((_bufLen < 56) ? 56 : 120) - _bufLen)..[0] = 0x80;
    final len = Uint8List(8);
    store32BE(len, 0, hi);
    store32BE(len, 4, lo);
    add(pad);
    add(len);
    _closed = true;
    final out = Uint8List(20);
    for (var i = 0; i < 5; i++) {
      store32BE(out, 4 * i, _h[i]);
    }
    return out;
  }

  @override
  HashSink clone() {
    final c = _Sha1Sink(Uint32List.fromList(_h));
    c._buf.setAll(0, _buf);
    c._bufLen = _bufLen;
    c._total = _total;
    return c;
  }
}
