// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// BLAKE2b (RFC 7693), unkeyed, only as the hash inside Argon2 (RFC 9106,
/// 3.2 and 3.3). Not offered as an algorithm of its own.
///
/// Two implementations, chosen at compile time ([wideInt]): 64-bit words
/// as native ints on the VM and dart2wasm (arithmetic wraps mod 2^64
/// there), (hi, lo) pairs of 32-bit halves under dart2js.
library;

import 'dart:typed_data';

import '../foundation/bytes.dart';
import '../foundation/platform.dart';

const int _m = 0xffffffff;

// RFC 7693, 2.6 (the SHA-512 IV), as (hi, lo) pairs.
const List<int> _iv = [
  0x6a09e667, 0xf3bcc908, 0xbb67ae85, 0x84caa73b, //
  0x3c6ef372, 0xfe94f82b, 0xa54ff53a, 0x5f1d36f1,
  0x510e527f, 0xade682d1, 0x9b05688c, 0x2b3e6c1f,
  0x1f83d9ab, 0xfb41bd6b, 0x5be0cd19, 0x137e2179,
];

// RFC 7693, 2.7.
const List<int> _sigma = [
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, //
  14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
  11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4,
  7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8,
  9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13,
  2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9,
  12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11,
  13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10,
  6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5,
  10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0,
];

/// BLAKE2b with an [outLength]-byte digest (1..64) of the concatenation
/// of [parts].
Uint8List blake2b(int outLength, List<List<int>> parts) {
  if (outLength < 1 || outLength > 64) {
    throw ArgumentError.value(outLength, 'outLength');
  }
  final s = wideInt ? _WideState(outLength) : _PairState(outLength);
  final buf = Uint8List(128);
  var used = 0, total = 0;
  for (final part in parts) {
    for (var i = 0; i < part.length; i++) {
      // A full buffer is compressed only when more data follows, so the
      // last block is always compressed with the final flag.
      if (used == 128) {
        total += 128;
        s.compress(buf, total, false);
        used = 0;
      }
      buf[used++] = part[i];
    }
  }
  total += used;
  buf.fillRange(used, 128, 0);
  s.compress(buf, total, true);
  final out = s.output(outLength);
  zeroize(buf);
  return out;
}

abstract class _State {
  /// [t] is the byte count so far (below 2^53 here, so its high 64 bits
  /// are zero).
  void compress(Uint8List m, int t, bool last);
  Uint8List output(int n);
}

final class _WideState implements _State {
  final Int64List h = Int64List(8);
  final Int64List v = Int64List(16);
  final Int64List w = Int64List(16);

  _WideState(int n) {
    for (var i = 0; i < 8; i++) {
      h[i] = (_iv[2 * i] << 32) | _iv[2 * i + 1];
    }
    h[0] ^= 0x01010000 ^ n;
  }

  @pragma('vm:prefer-inline')
  static int _r(int x, int n) => (x >>> n) | (x << (64 - n));

  @override
  void compress(Uint8List m, int t, bool last) {
    for (var i = 0; i < 16; i++) {
      w[i] = load32LE(m, 8 * i) | (load32LE(m, 8 * i + 4) << 32);
    }
    for (var i = 0; i < 8; i++) {
      v[i] = h[i];
      v[i + 8] = (_iv[2 * i] << 32) | _iv[2 * i + 1];
    }
    v[12] ^= t;
    if (last) v[14] = ~v[14];
    for (var r = 0; r < 12; r++) {
      final s = 16 * (r % 10);
      _g(0, 4, 8, 12, _sigma[s], _sigma[s + 1]);
      _g(1, 5, 9, 13, _sigma[s + 2], _sigma[s + 3]);
      _g(2, 6, 10, 14, _sigma[s + 4], _sigma[s + 5]);
      _g(3, 7, 11, 15, _sigma[s + 6], _sigma[s + 7]);
      _g(0, 5, 10, 15, _sigma[s + 8], _sigma[s + 9]);
      _g(1, 6, 11, 12, _sigma[s + 10], _sigma[s + 11]);
      _g(2, 7, 8, 13, _sigma[s + 12], _sigma[s + 13]);
      _g(3, 4, 9, 14, _sigma[s + 14], _sigma[s + 15]);
    }
    for (var i = 0; i < 8; i++) {
      h[i] ^= v[i] ^ v[i + 8];
    }
  }

  // RFC 7693, 3.1. Takes the indices of the message words, not their
  // values: on the VM a 64-bit argument that does not fit a small integer
  // is boxed, so passing secret words would make the time depend on them.
  @pragma('vm:prefer-inline')
  void _g(int a, int b, int c, int d, int xi, int yi) {
    final x = w[xi], y = w[yi];
    var va = v[a], vb = v[b], vc = v[c], vd = v[d];
    va = va + vb + x;
    vd = _r(vd ^ va, 32);
    vc = vc + vd;
    vb = _r(vb ^ vc, 24);
    va = va + vb + y;
    vd = _r(vd ^ va, 16);
    vc = vc + vd;
    vb = _r(vb ^ vc, 63);
    v[a] = va;
    v[b] = vb;
    v[c] = vc;
    v[d] = vd;
  }

  @override
  Uint8List output(int n) {
    final full = Uint8List(64);
    for (var i = 0; i < 8; i++) {
      store32LE(full, 8 * i, h[i] & _m);
      store32LE(full, 8 * i + 4, (h[i] >>> 32) & _m);
    }
    final out = full.sublist(0, n);
    zeroize(full);
    h.fillRange(0, 8, 0);
    v.fillRange(0, 16, 0);
    w.fillRange(0, 16, 0);
    return out;
  }
}

// Word i is (x[2i] = hi, x[2i + 1] = lo). Sums of up to three 32-bit
// halves stay below 2^35, exact under dart2js; the carry is the part above
// 2^32.
final class _PairState implements _State {
  final Uint32List h = Uint32List(16);
  final Uint32List v = Uint32List(32);
  final Uint32List w = Uint32List(32);

  _PairState(int n) {
    h.setAll(0, _iv);
    h[1] ^= 0x01010000 ^ n;
  }

  @override
  void compress(Uint8List m, int t, bool last) {
    for (var i = 0; i < 16; i++) {
      w[2 * i + 1] = load32LE(m, 8 * i);
      w[2 * i] = load32LE(m, 8 * i + 4);
    }
    for (var i = 0; i < 16; i++) {
      v[i] = h[i];
      v[i + 16] = _iv[i];
    }
    v[25] ^= lo32(t); // v[12] low
    v[24] ^= hi32(t); // v[12] high (t < 2^53)
    if (last) {
      v[28] ^= _m;
      v[29] ^= _m;
    }
    for (var r = 0; r < 12; r++) {
      final s = 16 * (r % 10);
      _g(0, 4, 8, 12, _sigma[s], _sigma[s + 1]);
      _g(1, 5, 9, 13, _sigma[s + 2], _sigma[s + 3]);
      _g(2, 6, 10, 14, _sigma[s + 4], _sigma[s + 5]);
      _g(3, 7, 11, 15, _sigma[s + 6], _sigma[s + 7]);
      _g(0, 5, 10, 15, _sigma[s + 8], _sigma[s + 9]);
      _g(1, 6, 11, 12, _sigma[s + 10], _sigma[s + 11]);
      _g(2, 7, 8, 13, _sigma[s + 12], _sigma[s + 13]);
      _g(3, 4, 9, 14, _sigma[s + 14], _sigma[s + 15]);
    }
    for (var i = 0; i < 16; i++) {
      h[i] ^= v[i] ^ v[i + 16];
    }
  }

  void _g(int a, int b, int c, int d, int x, int y) {
    var ah = v[2 * a], al = v[2 * a + 1], bh = v[2 * b], bl = v[2 * b + 1];
    var ch = v[2 * c], cl = v[2 * c + 1], dh = v[2 * d], dl = v[2 * d + 1];
    // a = a + b + m[x]
    var lo = al + bl + w[2 * x + 1];
    ah = lo32(ah + bh + w[2 * x] + hi32(lo));
    al = lo32(lo);
    // d = (d ^ a) >>> 32
    var th = dh ^ ah, tl = dl ^ al;
    dh = tl;
    dl = th;
    // c = c + d
    lo = cl + dl;
    ch = lo32(ch + dh + hi32(lo));
    cl = lo32(lo);
    // b = (b ^ c) >>> 24
    th = bh ^ ch;
    tl = bl ^ cl;
    bh = ((th >>> 24) | (tl << 8)) & _m;
    bl = ((tl >>> 24) | (th << 8)) & _m;
    // a = a + b + m[y]
    lo = al + bl + w[2 * y + 1];
    ah = lo32(ah + bh + w[2 * y] + hi32(lo));
    al = lo32(lo);
    // d = (d ^ a) >>> 16
    th = dh ^ ah;
    tl = dl ^ al;
    dh = ((th >>> 16) | (tl << 16)) & _m;
    dl = ((tl >>> 16) | (th << 16)) & _m;
    // c = c + d
    lo = cl + dl;
    ch = lo32(ch + dh + hi32(lo));
    cl = lo32(lo);
    // b = (b ^ c) >>> 63, that is, rotated left by 1
    th = bh ^ ch;
    tl = bl ^ cl;
    bh = ((th << 1) | (tl >>> 31)) & _m;
    bl = ((tl << 1) | (th >>> 31)) & _m;
    v[2 * a] = ah;
    v[2 * a + 1] = al;
    v[2 * b] = bh;
    v[2 * b + 1] = bl;
    v[2 * c] = ch;
    v[2 * c + 1] = cl;
    v[2 * d] = dh;
    v[2 * d + 1] = dl;
  }

  @override
  Uint8List output(int n) {
    final full = Uint8List(64);
    for (var i = 0; i < 8; i++) {
      store32LE(full, 8 * i, h[2 * i + 1]);
      store32LE(full, 8 * i + 4, h[2 * i]);
    }
    final out = full.sublist(0, n);
    zeroize(full);
    h.fillRange(0, 16, 0);
    v.fillRange(0, 32, 0);
    w.fillRange(0, 32, 0);
    return out;
  }
}

/// The two implementations, for the differential test on the VM.
Uint8List blake2bWith(int outLength, List<int> data, {required bool wide}) {
  final s = wide ? _WideState(outLength) : _PairState(outLength);
  final buf = Uint8List(128);
  var off = 0, total = 0;
  while (data.length - off > 128) {
    buf.setRange(0, 128, data, off);
    off += 128;
    total += 128;
    s.compress(buf, total, false);
  }
  buf
    ..fillRange(0, 128, 0)
    ..setRange(0, data.length - off, data, off);
  total += data.length - off;
  s.compress(buf, total, true);
  return s.output(outLength);
}
