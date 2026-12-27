// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Poly1305 (RFC 8439, section 2.5) in constant time.
///
/// The accumulator and r are numbers below 2^130 held in limbs of B bits:
/// five 26-bit limbs where `int` is 64-bit (VM, dart2wasm) and ten 13-bit
/// limbs under dart2js, so that every product and every sum of products is
/// exact (below 2^58, resp. 2^34) and carries can be taken without
/// rounding. 2^130 = 2^(5·26) = 2^(10·13), and 2^130 ≡ 5 (mod p), so a
/// product's limbs above the top wrap around multiplied by 5. There are no
/// branches or indices on secret data; the final reduction selects with a
/// mask. Both limb sizes are tested against each other on the VM.
library;

import 'dart:typed_data';

import '../foundation/bytes.dart';
import '../foundation/platform.dart';

/// Poly1305 with a one-time 32-byte [key] = r || s.
final class Poly1305 {
  final int _bits;
  final int _n; // limbs
  final int _base, _mask;
  final List<int> _r, _r5, _h;
  final Uint8List _s;
  final Uint8List _buf = Uint8List(16);
  int _bufLen = 0;
  bool _closed = false;

  Poly1305._(this._bits, Uint8List key)
    : _n = 130 ~/ _bits,
      _base = 1 << _bits,
      _mask = (1 << _bits) - 1,
      _r = _limbs(130 ~/ _bits, _bits),
      _r5 = _limbs(130 ~/ _bits, _bits),
      _h = _limbs(130 ~/ _bits, _bits),
      _s = Uint8List.fromList(key.sublist(16, 32)) {
    // r with the bits RFC 8439, 2.5 clears (clamping).
    final r = Uint8List.fromList(key.sublist(0, 16));
    for (final i in [3, 7, 11, 15]) {
      r[i] &= 15;
    }
    for (final i in [4, 8, 12]) {
      r[i] &= 252;
    }
    _toLimbs(r, 0, _r);
    for (var i = 0; i < _n; i++) {
      _r5[i] = 5 * _r[i];
    }
    zeroize(r);
  }

  /// Poly1305 for this platform.
  factory Poly1305(List<int> key) => Poly1305.withLimbs(key, wide: wideInt);

  /// With 26-bit ([wide]) or 13-bit limbs; for tests that compare them.
  factory Poly1305.withLimbs(List<int> key, {required bool wide}) {
    if (key.length != 32) throw ArgumentError('Poly1305 key must be 32 bytes');
    return Poly1305._(wide ? 26 : 13, Uint8List.fromList(key));
  }

  // floor(v / 2^bits) for 0 <= v < 2^53, the same arithmetic for every
  // value (no `~/` or `%`: see platform.dart).
  @pragma('vm:prefer-inline')
  @pragma('dart2js:prefer-inline')
  int _hi(int v) => shrExact(v, _bits, _base);

  // The 16 little-endian bytes of [b] plus [top] · 2^128, as limbs.
  void _toLimbs(Uint8List b, int top, List<int> out) {
    var acc = 0, accBits = 0, k = 0;
    for (var i = 0; i < 16; i++) {
      acc += b[i] * (1 << accBits); // below 2^(bits + 8)
      accBits += 8;
      while (accBits >= _bits && k < _n) {
        out[k++] = acc & _mask;
        acc = _hi(acc);
        accBits -= _bits;
      }
    }
    // 128 bits used; the rest of the top limb holds bit 128 (top).
    out[k] = acc + top * (1 << accBits);
    for (var i = k + 1; i < _n; i++) {
      out[i] = 0;
    }
  }

  void add(List<int> data) {
    if (_closed) throw StateError('Poly1305 already closed');
    for (var i = 0; i < data.length; i++) {
      _buf[_bufLen++] = data[i];
      if (_bufLen == 16) {
        _block(_buf, 1);
        _bufLen = 0;
      }
    }
  }

  late final List<int> _m = _limbs(10, _bits);
  late final List<int> _d = _limbs(10, _bits);

  // Limb arrays: a typed Int64List on the VM and in wasm (a value in a
  // plain List<int> that does not fit a small integer is boxed, and the
  // allocation makes the time depend on it); under dart2js a plain list,
  // known to the compiler as one type, whose values all stay below 2^14.
  static List<int> _limbs(int n, int bits) =>
      wideInt ? Int64List(n) : List<int>.filled(n, 0);

  // h = (h + m + top·2^128) · r mod (almost) p.
  void _block(Uint8List b, int top) {
    final n = _n, h = _h, r = _r, r5 = _r5, d = _d;
    _toLimbs(b, top, _m);
    for (var i = 0; i < n; i++) {
      h[i] += _m[i];
    }
    var c = 0;
    for (var i = 0; i < n; i++) {
      var sum = 0;
      for (var j = 0; j <= i; j++) {
        sum += h[j] * r[i - j];
      }
      for (var j = i + 1; j < n; j++) {
        sum += h[j] * r5[n + i - j];
      }
      // Carry as we go: only the low B bits are stored, so every value in
      // the arrays stays a small integer (under dart2js a JavaScript array
      // holding a number of 2^31 or more changes representation, which
      // costs time only for such values); the large sums stay in locals.
      final v = sum + c;
      c = _hi(v);
      d[i] = v & _mask;
    }
    for (var i = 0; i < n; i++) {
      h[i] = d[i];
    }
    // The top carry wraps times 5.
    var v = h[0] + 5 * c;
    h[0] = v & _mask;
    c = _hi(v);
    h[1] += c;
  }

  /// The 16-byte tag.
  Uint8List close() {
    if (_closed) throw StateError('Poly1305 already closed');
    _closed = true;
    if (_bufLen > 0) {
      // RFC 8439, 2.5: the last partial block gets a 0x01 byte after it.
      _buf[_bufLen] = 1;
      _buf.fillRange(_bufLen + 1, 16, 0);
      _block(_buf, 0);
    }
    final n = _n, h = _h;
    // Full carry three times: after the second, only h[0] can exceed B
    // bits (by at most 4); the third leaves every limb below 2^B.
    for (var pass = 0; pass < 3; pass++) {
      var c = 0;
      for (var i = 0; i < n; i++) {
        final v = h[i] + c;
        h[i] = v & _mask;
        c = _hi(v);
      }
      h[0] += 5 * c;
    }
    // g = h + 5 - 2^130; if g >= 0 then h >= p and h - p = g.
    final g = _limbs(n, _bits);
    var c = 5;
    for (var i = 0; i < n; i++) {
      final v = h[i] + c;
      g[i] = v & _mask;
      c = _hi(v);
    }
    // c is 1 exactly when h + 5 >= 2^130.
    final mask = -c; // 0 or -1
    for (var i = 0; i < n; i++) {
      h[i] = (h[i] ^ ((h[i] ^ g[i]) & mask)) & _mask;
    }
    // tag = (h + s) mod 2^128, little-endian.
    final out = Uint8List(16);
    var acc = 0, accBits = 0, k = 0, carry = 0;
    for (var i = 0; i < 16; i++) {
      while (accBits < 8) {
        acc += h[k++] * (1 << accBits);
        accBits += _bits;
      }
      final v = (acc & 0xff) + _s[i] + carry;
      out[i] = v & 0xff;
      carry = ctShr(v, 8); // v < 2^10
      acc = shrExact(acc, 8, 256);
      accBits -= 8;
    }
    for (final x in [_r, _r5, _h, g, _m, _d]) {
      x.fillRange(0, x.length, 0);
    }
    zeroize(_s);
    zeroize(_buf);
    return out;
  }
}

/// The Poly1305 tag of [data] under the one-time [key].
Uint8List poly1305(List<int> key, List<int> data) =>
    (Poly1305(key)..add(data)).close();
