// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// SHA-256 and SHA-224 (FIPS 180-4, sections 5.3.2, 5.3.3 and 6.2).
///
/// SHA-224 is here only for reading old encrypted PKCS#8 keys (PBES2 with
/// HMAC-SHA224); the core does not offer it.
library;

import 'dart:typed_data';

import '../foundation/bytes.dart';
import '../foundation/word32.dart';
import 'hash.dart';

/// SHA-256 and SHA-224.
final class Sha256 implements Hash {
  @override
  final String name;
  @override
  final int outputLength;
  final List<int> _iv;

  const Sha256._(this.name, this.outputLength, this._iv);

  /// SHA-256: FIPS 180-4, 5.3.3.
  static const sha256 = Sha256._('SHA-256', 32, [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, //
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);

  /// SHA-224: FIPS 180-4, 5.3.2 (compatibility only).
  static const sha224 = Sha256._('SHA-224', 28, [
    0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, //
    0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4,
  ]);

  @override
  int get blockLength => 64;

  @override
  HashSink start() => _Sha256Sink(outputLength, Uint32List.fromList(_iv));
}

// FIPS 180-4, 4.2.2.
const List<int> _k = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, //
  0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

final class _Sha256Sink implements HashSink {
  final int _outLen;
  final Uint32List _h;
  final Uint8List _buf = Uint8List(64);
  final Uint32List _w = Uint32List(64);
  int _bufLen = 0;
  int _total = 0; // bytes
  bool _closed = false;

  _Sha256Sink(this._outLen, this._h);

  @override
  void add(List<int> data) {
    if (_closed) throw StateError('hash already closed');
    var i = 0;
    final n = data.length;
    _total += n;
    if (_bufLen > 0) {
      while (_bufLen < 64 && i < n) {
        _buf[_bufLen++] = data[i++];
      }
      if (_bufLen < 64) return;
      _block(_buf, 0);
      _bufLen = 0;
    }
    while (n - i >= 64) {
      _block(data, i);
      i += 64;
    }
    while (i < n) {
      _buf[_bufLen++] = data[i++];
    }
  }

  // FIPS 180-4, 6.2.2.
  void _block(List<int> m, int off) {
    final w = _w;
    for (var t = 0; t < 16; t++) {
      w[t] = load32BE(m, off + 4 * t);
    }
    for (var t = 16; t < 64; t++) {
      final x = w[t - 15], y = w[t - 2];
      final s0 = rotr32(x, 7) ^ rotr32(x, 18) ^ (x >>> 3);
      final s1 = rotr32(y, 17) ^ rotr32(y, 19) ^ (y >>> 10);
      w[t] = (s1 + w[t - 7] + s0 + w[t - 16]) & 0xffffffff;
    }
    var a = _h[0], b = _h[1], c = _h[2], d = _h[3];
    var e = _h[4], f = _h[5], g = _h[6], h = _h[7];
    for (var t = 0; t < 64; t++) {
      final s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      final ch = (e & f) ^ ((e ^ 0xffffffff) & g);
      final t1 = (h + s1 + ch + _k[t] + w[t]) & 0xffffffff;
      final s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      final maj = (a & b) ^ (a & c) ^ (b & c);
      final t2 = (s0 + maj) & 0xffffffff;
      h = g;
      g = f;
      f = e;
      e = add32(d, t1);
      d = c;
      c = b;
      b = a;
      a = add32(t1, t2);
    }
    _h[0] = add32(_h[0], a);
    _h[1] = add32(_h[1], b);
    _h[2] = add32(_h[2], c);
    _h[3] = add32(_h[3], d);
    _h[4] = add32(_h[4], e);
    _h[5] = add32(_h[5], f);
    _h[6] = add32(_h[6], g);
    _h[7] = add32(_h[7], h);
  }

  @override
  Uint8List close() {
    if (_closed) throw StateError('hash already closed');
    _closed = true;
    // FIPS 180-4, 5.1.1: 0x80, zeros, the length in bits as 64 bits.
    final hi = _total ~/ 0x20000000; // (total * 8) / 2^32
    final lo = (_total % 0x20000000) * 8;
    _buf[_bufLen++] = 0x80;
    if (_bufLen > 56) {
      _buf.fillRange(_bufLen, 64, 0);
      _block(_buf, 0);
      _bufLen = 0;
    }
    _buf.fillRange(_bufLen, 56, 0);
    store32BE(_buf, 56, hi);
    store32BE(_buf, 60, lo);
    _block(_buf, 0);
    final out = Uint8List(32);
    for (var i = 0; i < 8; i++) {
      store32BE(out, 4 * i, _h[i]);
    }
    _buf.fillRange(0, 64, 0);
    _w.fillRange(0, 64, 0);
    return _outLen == 32 ? out : out.sublist(0, _outLen);
  }

  @override
  HashSink clone() {
    if (_closed) throw StateError('hash already closed');
    final c = _Sha256Sink(_outLen, Uint32List.fromList(_h));
    c._buf.setAll(0, _buf);
    c._bufLen = _bufLen;
    c._total = _total;
    return c;
  }
}
