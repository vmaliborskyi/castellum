// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// SHA-512 and SHA-384 (FIPS 180-4, sections 5.3.4, 5.3.5 and 6.4).
///
/// The words are 64 bits. Where `int` is 64-bit (VM, dart2wasm) they are
/// plain ints, and additions wrap modulo 2^64 by themselves; under dart2js
/// each word is a pair of 32-bit halves. The choice is a compile-time
/// constant ([wideInt]), so each compiler keeps one implementation. Both
/// are tested against each other on the VM, where both run.
library;

import 'dart:typed_data';

import '../foundation/bytes.dart';
import '../foundation/platform.dart';
import 'hash.dart';

/// SHA-512 and SHA-384.
final class Sha512 implements Hash {
  @override
  final String name;
  @override
  final int outputLength;
  final List<int> _iv; // 8 words as (hi, lo) pairs

  const Sha512._(this.name, this.outputLength, this._iv);

  /// SHA-512: FIPS 180-4, 5.3.5.
  static const sha512 = Sha512._('SHA-512', 64, [
    0x6a09e667, 0xf3bcc908, 0xbb67ae85, 0x84caa73b, //
    0x3c6ef372, 0xfe94f82b, 0xa54ff53a, 0x5f1d36f1,
    0x510e527f, 0xade682d1, 0x9b05688c, 0x2b3e6c1f,
    0x1f83d9ab, 0xfb41bd6b, 0x5be0cd19, 0x137e2179,
  ]);

  /// SHA-384: FIPS 180-4, 5.3.4.
  static const sha384 = Sha512._('SHA-384', 48, [
    0xcbbb9d5d, 0xc1059ed8, 0x629a292a, 0x367cd507, //
    0x9159015a, 0x3070dd17, 0x152fecd8, 0xf70e5939,
    0x67332667, 0xffc00b31, 0x8eb44a87, 0x68581511,
    0xdb0c2e0d, 0x64f98fa7, 0x47b5481d, 0xbefa4fa4,
  ]);

  @override
  int get blockLength => 128;

  @override
  HashSink start() => startWith(wide: wideInt);

  /// A sink with the 64-bit ([wide]) or the 32-bit pair implementation.
  /// Only for tests that compare the two; [start] picks the right one.
  HashSink startWith({required bool wide}) =>
      _Sha512Sink(outputLength, wide, Uint32List.fromList(_iv));
}

// FIPS 180-4, 4.2.3: 80 words as (hi, lo) pairs.
const List<int> _k = [
  0x428a2f98, 0xd728ae22, 0x71374491, 0x23ef65cd, 0xb5c0fbcf, 0xec4d3b2f, //
  0xe9b5dba5, 0x8189dbbc, 0x3956c25b, 0xf348b538, 0x59f111f1, 0xb605d019,
  0x923f82a4, 0xaf194f9b, 0xab1c5ed5, 0xda6d8118, 0xd807aa98, 0xa3030242,
  0x12835b01, 0x45706fbe, 0x243185be, 0x4ee4b28c, 0x550c7dc3, 0xd5ffb4e2,
  0x72be5d74, 0xf27b896f, 0x80deb1fe, 0x3b1696b1, 0x9bdc06a7, 0x25c71235,
  0xc19bf174, 0xcf692694, 0xe49b69c1, 0x9ef14ad2, 0xefbe4786, 0x384f25e3,
  0x0fc19dc6, 0x8b8cd5b5, 0x240ca1cc, 0x77ac9c65, 0x2de92c6f, 0x592b0275,
  0x4a7484aa, 0x6ea6e483, 0x5cb0a9dc, 0xbd41fbd4, 0x76f988da, 0x831153b5,
  0x983e5152, 0xee66dfab, 0xa831c66d, 0x2db43210, 0xb00327c8, 0x98fb213f,
  0xbf597fc7, 0xbeef0ee4, 0xc6e00bf3, 0x3da88fc2, 0xd5a79147, 0x930aa725,
  0x06ca6351, 0xe003826f, 0x14292967, 0x0a0e6e70, 0x27b70a85, 0x46d22ffc,
  0x2e1b2138, 0x5c26c926, 0x4d2c6dfc, 0x5ac42aed, 0x53380d13, 0x9d95b3df,
  0x650a7354, 0x8baf63de, 0x766a0abb, 0x3c77b2a8, 0x81c2c92e, 0x47edaee6,
  0x92722c85, 0x1482353b, 0xa2bfe8a1, 0x4cf10364, 0xa81a664b, 0xbc423001,
  0xc24b8b70, 0xd0f89791, 0xc76c51a3, 0x0654be30, 0xd192e819, 0xd6ef5218,
  0xd6990624, 0x5565a910, 0xf40e3585, 0x5771202a, 0x106aa070, 0x32bbd1b8,
  0x19a4c116, 0xb8d2d0c8, 0x1e376c08, 0x5141ab53, 0x2748774c, 0xdf8eeb99,
  0x34b0bcb5, 0xe19b48a8, 0x391c0cb3, 0xc5c95a63, 0x4ed8aa4a, 0xe3418acb,
  0x5b9cca4f, 0x7763e373, 0x682e6ff3, 0xd6b2b8a3, 0x748f82ee, 0x5defb2fc,
  0x78a5636f, 0x43172f60, 0x84c87814, 0xa1f0ab72, 0x8cc70208, 0x1a6439ec,
  0x90befffa, 0x23631e28, 0xa4506ceb, 0xde82bde9, 0xbef9a3f7, 0xb2c67915,
  0xc67178f2, 0xe372532b, 0xca273ece, 0xea26619c, 0xd186b8c7, 0x21c0c207,
  0xeada7dd6, 0xcde0eb1e, 0xf57d4f7f, 0xee6ed178, 0x06f067aa, 0x72176fba,
  0x0a637dc5, 0xa2c898a6, 0x113f9804, 0xbef90dae, 0x1b710b35, 0x131c471b,
  0x28db77f5, 0x23047d84, 0x32caab7b, 0x40c72493, 0x3c9ebe0a, 0x15c9bebc,
  0x431d67c4, 0x9c100d4c, 0x4cc5d4be, 0xcb3e42b6, 0x597f299c, 0xfc657e2a,
  0x5fcb6fab, 0x3ad6faec, 0x6c44198c, 0x4a475817,
];

// The constants as 64-bit ints, built on first use on wide platforms only
// (a literal above 2^53 does not compile for JavaScript).
final List<int> _k64 = List.generate(
  80,
  (i) => (_k[2 * i] << 32) | _k[2 * i + 1],
);

const int _m = 0xffffffff;

// 64-bit rotation and shift of a word given as (h, l) halves, 0 < n < 64,
// n != 32: the high and the low half of the result. Inlined, so that the
// branch on the constant n folds away and, under dart2js, no 32-bit half of
// 2^31 or more is passed through a call (the engine would box it as a heap
// number, which costs time only for such values).
@pragma('dart2js:prefer-inline')
@pragma('vm:prefer-inline')
int _rotrH(int h, int l, int n) => n < 32
    ? ((h >>> n) | (l << (32 - n))) & _m
    : ((l >>> (n - 32)) | (h << (64 - n))) & _m;
@pragma('dart2js:prefer-inline')
@pragma('vm:prefer-inline')
int _rotrL(int h, int l, int n) => n < 32
    ? ((l >>> n) | (h << (32 - n))) & _m
    : ((h >>> (n - 32)) | (l << (64 - n))) & _m;
@pragma('dart2js:prefer-inline')
@pragma('vm:prefer-inline')
int _shrL(int h, int l, int n) => ((l >>> n) | (h << (32 - n))) & _m;

// 64-bit rotation, inlined: on the VM a 64-bit argument that does not fit
// a small integer is boxed, which costs time only for such values.
@pragma('vm:prefer-inline')
int _rotr64(int x, int n) => (x >>> n) | (x << (64 - n));

final class _Sha512Sink implements HashSink {
  final int _outLen;
  final bool _wide;
  final Uint32List _h; // 8 words as (hi, lo)
  final Uint8List _buf = Uint8List(128);
  int _bufLen = 0;
  int _total = 0; // bytes
  bool _closed = false;

  // Message schedule: 80 words, as ints (wide) or (hi, lo) pairs.
  // Typed lists of one concrete type each: a 64-bit value stored in a plain
  // List<int>, or read through a list of unknown type, is boxed on the VM
  // when it does not fit a small integer, and the allocation makes the time
  // depend on the values.
  late final Int64List _w64 = Int64List(80);
  late final Uint32List _w32 = Uint32List(160);

  _Sha512Sink(this._outLen, this._wide, this._h);

  @override
  void add(List<int> data) {
    if (_closed) throw StateError('hash already closed');
    var i = 0;
    final n = data.length;
    _total += n;
    if (_bufLen > 0) {
      while (_bufLen < 128 && i < n) {
        _buf[_bufLen++] = data[i++];
      }
      if (_bufLen < 128) return;
      _block(_buf, 0);
      _bufLen = 0;
    }
    while (n - i >= 128) {
      _block(data, i);
      i += 128;
    }
    while (i < n) {
      _buf[_bufLen++] = data[i++];
    }
  }

  void _block(List<int> m, int off) =>
      _wide ? _blockWide(m, off) : _blockPairs(m, off);

  // FIPS 180-4, 6.4.2, on 64-bit ints.
  void _blockWide(List<int> m, int off) {
    final w = _w64;
    for (var t = 0; t < 16; t++) {
      w[t] = (load32BE(m, off + 8 * t) << 32) | load32BE(m, off + 8 * t + 4);
    }
    for (var t = 16; t < 80; t++) {
      final x = w[t - 15], y = w[t - 2];
      final s0 = _rotr64(x, 1) ^ _rotr64(x, 8) ^ (x >>> 7);
      final s1 = _rotr64(y, 19) ^ _rotr64(y, 61) ^ (y >>> 6);
      w[t] = s1 + w[t - 7] + s0 + w[t - 16];
    }
    final hs = Int64List(8);
    for (var i = 0; i < 8; i++) {
      hs[i] = (_h[2 * i] << 32) | _h[2 * i + 1];
    }
    var a = hs[0], b = hs[1], c = hs[2], d = hs[3];
    var e = hs[4], f = hs[5], g = hs[6], h = hs[7];
    for (var t = 0; t < 80; t++) {
      final s1 = _rotr64(e, 14) ^ _rotr64(e, 18) ^ _rotr64(e, 41);
      final ch = (e & f) ^ (~e & g);
      final t1 = h + s1 + ch + _k64[t] + w[t];
      final s0 = _rotr64(a, 28) ^ _rotr64(a, 34) ^ _rotr64(a, 39);
      final maj = (a & b) ^ (a & c) ^ (b & c);
      final t2 = s0 + maj;
      h = g;
      g = f;
      f = e;
      e = d + t1;
      d = c;
      c = b;
      b = a;
      a = t1 + t2;
    }
    final out = Int64List(8)
      ..[0] = a
      ..[1] = b
      ..[2] = c
      ..[3] = d
      ..[4] = e
      ..[5] = f
      ..[6] = g
      ..[7] = h;
    for (var i = 0; i < 8; i++) {
      final v = hs[i] + out[i];
      _h[2 * i] = (v >>> 32) & _m;
      _h[2 * i + 1] = v & _m;
    }
  }

  // FIPS 180-4, 6.4.2, on (hi, lo) pairs of 32-bit halves. A sum of up to
  // five 32-bit halves is below 2^35, exact under dart2js; its carry is the
  // part above 2^32.
  void _blockPairs(List<int> m, int off) {
    final w = _w32;
    for (var t = 0; t < 32; t++) {
      w[t] = load32BE(m, off + 4 * t);
    }
    for (var t = 16; t < 80; t++) {
      final xh = w[2 * (t - 15)], xl = w[2 * (t - 15) + 1];
      final yh = w[2 * (t - 2)], yl = w[2 * (t - 2) + 1];
      final s0h = _rotrH(xh, xl, 1) ^ _rotrH(xh, xl, 8) ^ (xh >>> 7);
      final s0l = _rotrL(xh, xl, 1) ^ _rotrL(xh, xl, 8) ^ _shrL(xh, xl, 7);
      final s1h = _rotrH(yh, yl, 19) ^ _rotrH(yh, yl, 61) ^ (yh >>> 6);
      final s1l = _rotrL(yh, yl, 19) ^ _rotrL(yh, yl, 61) ^ _shrL(yh, yl, 6);
      final lo = s1l + w[2 * (t - 7) + 1] + s0l + w[2 * (t - 16) + 1];
      final hi = s1h + w[2 * (t - 7)] + s0h + w[2 * (t - 16)] + hi32(lo);
      w[2 * t] = lo32(hi);
      w[2 * t + 1] = lo32(lo);
    }
    var ah = _h[0], al = _h[1], bh = _h[2], bl = _h[3];
    var ch = _h[4], cl = _h[5], dh = _h[6], dl = _h[7];
    var eh = _h[8], el = _h[9], fh = _h[10], fl = _h[11];
    var gh = _h[12], gl = _h[13], hh = _h[14], hl = _h[15];
    for (var t = 0; t < 80; t++) {
      final s1h = _rotrH(eh, el, 14) ^ _rotrH(eh, el, 18) ^ _rotrH(eh, el, 41);
      final s1l = _rotrL(eh, el, 14) ^ _rotrL(eh, el, 18) ^ _rotrL(eh, el, 41);
      final chh = (eh & fh) ^ ((eh ^ _m) & gh);
      final chl = (el & fl) ^ ((el ^ _m) & gl);
      final t1l = hl + s1l + chl + _k[2 * t + 1] + w[2 * t + 1];
      final t1h = lo32(hh + s1h + chh + _k[2 * t] + w[2 * t] + hi32(t1l));
      final t1lo = lo32(t1l);
      final s0h = _rotrH(ah, al, 28) ^ _rotrH(ah, al, 34) ^ _rotrH(ah, al, 39);
      final s0l = _rotrL(ah, al, 28) ^ _rotrL(ah, al, 34) ^ _rotrL(ah, al, 39);
      final majh = (ah & bh) ^ (ah & ch) ^ (bh & ch);
      final majl = (al & bl) ^ (al & cl) ^ (bl & cl);
      final t2l = s0l + majl;
      final t2h = lo32(s0h + majh + hi32(t2l));
      final t2lo = lo32(t2l);
      hh = gh;
      hl = gl;
      gh = fh;
      gl = fl;
      fh = eh;
      fl = el;
      final el2 = dl + t1lo;
      eh = lo32(dh + t1h + hi32(el2));
      el = lo32(el2);
      dh = ch;
      dl = cl;
      ch = bh;
      cl = bl;
      bh = ah;
      bl = al;
      final al2 = t1lo + t2lo;
      ah = lo32(t1h + t2h + hi32(al2));
      al = lo32(al2);
    }
    final out = [
      ah,
      al,
      bh,
      bl,
      ch,
      cl,
      dh,
      dl,
      eh,
      el,
      fh,
      fl,
      gh,
      gl,
      hh,
      hl,
    ];
    for (var i = 0; i < 8; i++) {
      final lo = _h[2 * i + 1] + out[2 * i + 1];
      _h[2 * i] = lo32(_h[2 * i] + out[2 * i] + hi32(lo));
      _h[2 * i + 1] = lo32(lo);
    }
  }

  @override
  Uint8List close() {
    if (_closed) throw StateError('hash already closed');
    _closed = true;
    // FIPS 180-4, 5.1.2: 0x80, zeros, the length in bits as 128 bits.
    final hi = _total ~/ 0x20000000;
    final lo = (_total % 0x20000000) * 8;
    _buf[_bufLen++] = 0x80;
    if (_bufLen > 112) {
      _buf.fillRange(_bufLen, 128, 0);
      _block(_buf, 0);
      _bufLen = 0;
    }
    _buf.fillRange(_bufLen, 120, 0);
    store32BE(_buf, 120, hi);
    store32BE(_buf, 124, lo);
    _block(_buf, 0);
    final out = Uint8List(64);
    for (var i = 0; i < 16; i++) {
      store32BE(out, 4 * i, _h[i]);
    }
    _buf.fillRange(0, 128, 0);
    if (_wide) {
      _w64.fillRange(0, 80, 0);
    } else {
      _w32.fillRange(0, 160, 0);
    }
    return _outLen == 64 ? out : out.sublist(0, _outLen);
  }

  @override
  HashSink clone() {
    if (_closed) throw StateError('hash already closed');
    final c = _Sha512Sink(_outLen, _wide, Uint32List.fromList(_h));
    c._buf.setAll(0, _buf);
    c._bufLen = _bufLen;
    c._total = _total;
    return c;
  }
}
