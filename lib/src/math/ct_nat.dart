// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Constant-time arithmetic on natural numbers of a fixed, public length,
/// for secret values that are not field elements: RSA primes and the
/// numbers derived from them (p − 1, λ(n), d, the CRT values).
///
/// A number is an [Int32List] of 24-bit limbs, least significant first,
/// the same layout as [CtModField] uses before Montgomery conversion. Every
/// function runs the same operations and memory accesses for every value of
/// a given length: no branches, early exits or indices that depend on the
/// values, no `~/`, `%` or `>>` on large or negative values (see
/// doc/CONSTANT_TIME.md), no BigInt. Lengths are public.
///
/// Division by a small public number works byte by byte with a
/// floating-point reciprocal (multiplication, whose time does not depend on
/// the operands), so every quotient stays below 2^31 and is exact after one
/// correction step.
library;

import 'dart:typed_data';

import '../foundation/bytes.dart';
import '../foundation/platform.dart';

const int _bits = 24;
const int _base = 1 << _bits;
const int _mask = _base - 1;

@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int _hi(int v) => shrExact(v, _bits, _base);

/// Limbs needed for [bytes] bytes.
int natLimbs(int bytes) => (8 * bytes + _bits - 1) ~/ _bits;

/// The big-endian [bytes] as a number of [limbs] limbs (the value must fit).
Int32List natFromBytesBE(List<int> bytes, int limbs) {
  if (8 * bytes.length > _bits * limbs) {
    throw ArgumentError('too many bytes for $limbs limbs');
  }
  final r = Int32List(limbs);
  final n = bytes.length;
  for (var i = 0; i < n; i++) {
    final bit = 8 * i; // position of byte n - 1 - i
    final limb = bit ~/ _bits; // public: depends on the index only
    final off = bit - limb * _bits;
    r[limb] |= (bytes[n - 1 - i] & 0xff) << off;
  }
  return r;
}

/// [a] as [length] big-endian bytes (the value must fit).
Uint8List natToBytesBE(Int32List a, int length) {
  final out = Uint8List(length);
  for (var i = 0; i < length; i++) {
    final bit = 8 * i;
    final limb = bit ~/ _bits;
    if (limb >= a.length) break; // public: lengths only
    final off = bit - limb * _bits;
    out[length - 1 - i] = ctShr(a[limb], off) & 0xff;
  }
  return out;
}

/// A copy of [a] with [limbs] limbs (zero-extended or truncated: the caller
/// knows the value fits).
Int32List natResize(Int32List a, int limbs) {
  final r = Int32List(limbs);
  for (var i = 0; i < limbs && i < a.length; i++) {
    r[i] = a[i];
  }
  return r;
}

/// r = a + b (same length); returns the carry (0 or 1). r may alias a or b.
int natAdd(Int32List r, Int32List a, Int32List b) {
  var c = 0;
  for (var i = 0; i < r.length; i++) {
    final v = a[i] + b[i] + c; // < 2^25
    r[i] = v & _mask;
    c = ctShr(v, _bits);
  }
  return c;
}

/// r = a − b (same length); returns the borrow (1 if a < b). r may alias.
int natSub(Int32List r, Int32List a, Int32List b) {
  var borrow = 0;
  for (var i = 0; i < r.length; i++) {
    final v = a[i] - b[i] - borrow + _base; // in [0, 2^25)
    r[i] = v & _mask;
    borrow = 1 - ctShr(v, _bits);
  }
  return borrow;
}

/// 1 if a < b (same length), else 0.
int natLess(Int32List a, Int32List b) {
  var borrow = 0;
  for (var i = 0; i < a.length; i++) {
    final v = a[i] - b[i] - borrow + _base;
    borrow = 1 - ctShr(v, _bits);
  }
  return borrow;
}

/// 1 if a == 0, else 0.
int natIsZero(Int32List a) {
  var acc = 0;
  for (var i = 0; i < a.length; i++) {
    acc |= a[i];
  }
  return ctIsNegative(acc - 1);
}

/// 1 if a == b (same length), else 0.
int natEquals(Int32List a, Int32List b) {
  var acc = 0;
  for (var i = 0; i < a.length; i++) {
    acc |= a[i] ^ b[i];
  }
  return ctIsNegative(acc - 1);
}

/// r = flag ? a : b, flag in {0, 1} (same lengths).
void natSelect(Int32List r, Int32List a, Int32List b, int flag) {
  for (var i = 0; i < r.length; i++) {
    r[i] = b[i] + (a[i] - b[i]) * flag;
  }
}

/// r = a · b; r has a.length + b.length limbs and must not alias.
void natMul(Int32List r, Int32List a, Int32List b) {
  r.fillRange(0, r.length, 0);
  for (var i = 0; i < a.length; i++) {
    final ai = a[i];
    var c = 0;
    for (var j = 0; j < b.length; j++) {
      final v = r[i + j] + ai * b[j] + c; // < 2^49
      r[i + j] = v & _mask;
      c = _hi(v);
    }
    r[i + b.length] = c;
  }
}

/// r = a · s + add for a small s and add (below 2^24); r has a.length + 1
/// limbs.
void natMulSmall(Int32List r, Int32List a, int s, [int add = 0]) {
  var c = add;
  for (var i = 0; i < a.length; i++) {
    final v = a[i] * s + c; // < 2^48 + 2^24
    r[i] = v & _mask;
    c = _hi(v);
  }
  r[a.length] = c;
}

// floor(v / s) for 0 <= v < 2^31 and a small public s, with the reciprocal
// [inv] = 1 / s: the estimate is off by at most one either way and is
// corrected without branches.
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int _divSmall(int v, int s, double inv) {
  var q = (v * inv).floor(); // v·inv < 2^31: one path in every compiler
  var r = v - q * s;
  final low = ctIsNegative(r); // estimate one too high
  q -= low;
  r += s * low;
  final high = 1 - ctIsNegative(r - s); // estimate one too low
  q += high;
  return q;
}

/// v mod s for a small value v (0 <= v < 2^31) and a small public s.
int natSmallMod(int v, int s) => v - _divSmall(v, s, 1 / s) * s;

/// a mod s for a small public s (1 < s < 2^22).
int natModSmall(Int32List a, int s) {
  final inv = 1 / s;
  var rem = 0;
  for (var i = a.length - 1; i >= 0; i--) {
    final limb = a[i];
    for (var k = 2; k >= 0; k--) {
      final v = rem * 256 + (ctShr(limb, 8 * k) & 0xff); // < 2^30
      rem = v - _divSmall(v, s, inv) * s;
    }
  }
  return rem;
}

/// r = floor(a / s) for a small public s (1 < s < 2^22); returns a mod s.
/// r may alias a.
int natDivSmall(Int32List r, Int32List a, int s) {
  final inv = 1 / s;
  var rem = 0;
  for (var i = a.length - 1; i >= 0; i--) {
    final limb = a[i];
    var q = 0;
    for (var k = 2; k >= 0; k--) {
      final v = rem * 256 + (ctShr(limb, 8 * k) & 0xff);
      final d = _divSmall(v, s, inv); // < 256
      rem = v - d * s;
      q = q * 256 + d;
    }
    r[i] = q;
  }
  return rem;
}

/// Shifts a right by one bit in place, [top] (0 or 1) entering at the top;
/// returns the bit shifted out.
int natShr1(Int32List a, [int top = 0]) {
  final out = a[0] & 1;
  for (var i = 0; i < a.length - 1; i++) {
    a[i] = ctShr(a[i], 1) | ((a[i + 1] & 1) << (_bits - 1));
  }
  a[a.length - 1] = ctShr(a[a.length - 1], 1) | (top << (_bits - 1));
  return out;
}

/// Shifts a left by one bit in place, [low] (0 or 1) entering at the
/// bottom; returns the bit shifted out of the top limb.
int natShl1(Int32List a, [int low = 0]) {
  var c = low;
  for (var i = 0; i < a.length; i++) {
    final v = (a[i] << 1) | c; // < 2^25
    a[i] = v & _mask;
    c = ctShr(v, _bits);
  }
  return c;
}

/// q = floor(a / b), rem = a mod b, for b != 0 (the caller checks), by
/// restoring division one bit at a time: the same steps for every value of
/// the given lengths. q has a.length limbs, rem b.length limbs.
void natDivMod(Int32List q, Int32List rem, Int32List a, Int32List b) {
  final n = b.length + 1;
  final r = Int32List(n), bb = natResize(b, n), t = Int32List(n);
  q.fillRange(0, q.length, 0);
  for (var i = a.length - 1; i >= 0; i--) {
    for (var k = _bits - 1; k >= 0; k--) {
      final bit = ctShr(a[i], k) & 1;
      natShl1(r, bit);
      final borrow = natSub(t, r, bb);
      natSelect(r, r, t, borrow); // keep r if r < b, else r − b
      natShl1(q, 1 - borrow);
    }
  }
  for (var i = 0; i < rem.length; i++) {
    rem[i] = r[i];
  }
  for (final x in [r, bb, t]) {
    x.fillRange(0, n, 0);
  }
}

/// The number of trailing zero bits of a, counted up to [cap] (a value
/// with more, or zero, gives cap).
int natTrailingZeros(Int32List a, int cap) {
  var count = 0, stillZero = 1;
  for (var k = 0; k < cap; k++) {
    final limb = k ~/ _bits; // public
    final bit = limb < a.length ? ctShr(a[limb], k - limb * _bits) & 1 : 0;
    stillZero &= 1 - bit;
    count += stillZero;
  }
  return count;
}

/// Shifts a right by s bits in place, 0 <= s <= cap, with cap conditional
/// one-bit shifts: the same steps for every s.
void natShrSecret(Int32List a, int s, int cap) {
  final t = Int32List(a.length);
  for (var k = 0; k < cap; k++) {
    for (var i = 0; i < a.length; i++) {
      t[i] = a[i];
    }
    natShr1(t);
    natSelect(a, t, a, ctIsNegative(k - s)); // shift while k < s
  }
  t.fillRange(0, t.length, 0);
}

/// gcd(a, b) (same length, not both zero), by the binary algorithm with a
/// fixed number of steps: each step halves one number or replaces the
/// larger of two odd numbers by half their difference, so 2 · (bits of the
/// length) steps bring one of them to zero whatever the values.
Int32List natGcd(Int32List a0, Int32List b0) {
  final n = a0.length;
  final a = Int32List.fromList(a0), b = Int32List.fromList(b0);
  final bitsLen = _bits * n;
  // Common power of two: shift both by the smaller trailing-zero count.
  final za = natTrailingZeros(a, bitsLen), zb = natTrailingZeros(b, bitsLen);
  final s = zb + (za - zb) * ctIsNegative(za - zb); // min(za, zb)
  natShrSecret(a, s, bitsLen);
  natShrSecret(b, s, bitsLen);
  final d1 = Int32List(n), d2 = Int32List(n), t = Int32List(n);
  for (var step = 0; step < 2 * bitsLen; step++) {
    final aEven = 1 - (a[0] & 1), bEven = 1 - (b[0] & 1);
    final bothOdd = (1 - aEven) * (1 - bEven);
    final aLess = natSub(d1, a, b); // d1 = a − b
    natSub(d2, b, a); // d2 = b − a
    natShr1(d1);
    natShr1(d2);
    // a: halved if even; (a − b)/2 if both odd and a >= b; else unchanged.
    for (var i = 0; i < n; i++) {
      t[i] = a[i];
    }
    natShr1(t);
    natSelect(a, t, a, aEven);
    natSelect(a, d1, a, bothOdd * (1 - aLess));
    // b: halved if even and a odd; (b − a)/2 if both odd and a < b.
    for (var i = 0; i < n; i++) {
      t[i] = b[i];
    }
    natShr1(t);
    natSelect(b, t, b, (1 - aEven) * bEven);
    natSelect(b, d2, b, bothOdd * aLess);
  }
  // One of them is zero now: the gcd of the odd parts is their sum.
  final g = Int32List(n);
  natAdd(g, a, b);
  // Times 2^s.
  final shifted = Int32List(n);
  for (var k = 0; k < bitsLen; k++) {
    for (var i = 0; i < n; i++) {
      shifted[i] = g[i];
    }
    natShl1(shifted);
    natSelect(g, shifted, g, ctIsNegative(k - s));
  }
  for (final x in [a, b, d1, d2, t, shifted]) {
    x.fillRange(0, n, 0);
  }
  return g;
}

// Swaps a and b when flag is 1 (same length).
void _condSwap(Int32List a, Int32List b, int flag) {
  for (var i = 0; i < a.length; i++) {
    final d = (a[i] ^ b[i]) * flag;
    a[i] ^= d;
    b[i] ^= d;
  }
}

/// x^-1 mod m for an odd modulus m (same length, 0 <= x < m), by the binary
/// extended Euclidean algorithm with a fixed number of steps (2 · the bits
/// of the length) and arithmetic selection, so neither x nor m steers it.
/// Returns the inverse and 1, or an unspecified value and 0 when
/// gcd(x, m) != 1.
///
/// Invariant: a ≡ u·x and b ≡ v·x (mod m). Each step makes a even (if a is
/// odd: swap so that a >= b, then a ← a − b, u ← u − v), then halves a and
/// u (mod m). When a reaches 0, b = gcd(x, m) and v = x^-1 if it is 1.
(Int32List, int) natModInverse(Int32List x, Int32List m) {
  final n = m.length;
  final a = Int32List.fromList(x), b = Int32List.fromList(m);
  final u = Int32List(n)..[0] = 1, v = Int32List(n);
  final t = Int32List(n), w = Int32List(n);
  for (var step = 0; step < 2 * _bits * n; step++) {
    final odd = a[0] & 1;
    final swap = odd * natLess(a, b);
    _condSwap(a, b, swap);
    _condSwap(u, v, swap);
    natSub(t, a, b);
    natSelect(a, t, a, odd);
    // u ← u − v mod m when a was odd
    final borrow = natSub(t, u, v);
    natAdd(w, t, m);
    natSelect(t, w, t, borrow);
    natSelect(u, t, u, odd);
    natShr1(a);
    // u ← u / 2 mod m: (u + m) / 2 when u is odd
    final uOdd = u[0] & 1;
    final c = natAdd(t, u, m);
    natSelect(u, t, u, uOdd);
    natShr1(u, c * uOdd);
  }
  final one = Int32List(n)..[0] = 1;
  final ok = natEquals(b, one);
  natWipe([a, b, u, t, w]);
  return (v, ok);
}

/// Wipes [xs].
void natWipe(List<Int32List> xs) {
  for (final x in xs) {
    x.fillRange(0, x.length, 0);
  }
}
