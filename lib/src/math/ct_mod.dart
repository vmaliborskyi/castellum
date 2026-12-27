// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Constant-time arithmetic modulo an odd number, for elliptic curves and
/// RSA.
///
/// Numbers are kept in Montgomery form as fixed-length arrays of 24-bit
/// limbs. Every operation runs the same sequence of arithmetic operations
/// and memory accesses whatever the values are: there are no branches and
/// no array indices that depend on secret data, and conditional steps are
/// done by arithmetic selection.
///
/// Why 24-bit limbs: a product of two limbs is below 2^48 and a sum of such
/// products with carries stays below 2^53, so all intermediate values are
/// exact both as 64-bit integers (VM, dart2wasm) and as JavaScript numbers
/// (dart2js). Under dart2js carries are taken by an exact floating-point
/// division by 2^24 and the low part by `& (2^24 - 1)` (exact below 2^53),
/// never with `~/`, `%` or `>>` on large values: dart2js compiles those
/// into helpers that branch on the value (see platform.dart).
///
/// Values cross the BigInt boundary only in [fromBigInt] and [toBigInt]:
/// Dart's BigInt is not constant-time, so the public API's BigInt inputs and
/// outputs remain the one place where timing may depend on lengths of
/// values.
library src.math.ct_mod;

import 'dart:typed_data';

import 'ct_mod31.dart';
import 'ct_nat.dart';
import '../foundation/bytes.dart';
import '../foundation/platform.dart';

const int _bits = 24;
const int _base = 1 << _bits; // 2^24
const int _mask = _base - 1;

// floor(v / 2^24) for 0 <= v < 2^53 without `~/`, which under dart2js
// branches on whether v fits in 32 bits (see platform.dart).
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int _hi(int v) => shrExact(v, _bits, _base);

// True where int is 64-bit (VM, dart2wasm): there carries are taken with
// shifts and masks, which are exact for the non-negative values below 2^53
// used here. Under dart2js (false) `~/` and subtraction are used instead.
// The condition is a compile-time constant, so each compiler keeps one
// branch only.
const bool _wide = 9007199254740992 + 1 != 9007199254740992;

class CtModField {
  /// Number of field operations performed, counted only when assertions
  /// are enabled (tests). Lets tests check that the sequence of operations
  /// does not depend on secret values. No cost in release builds.
  static int debugOperationCount = 0;

  static bool _count() {
    debugOperationCount++;
    return true;
  }

  /// The modulus. For a field made from a BigInt it is public; for
  /// [CtModField.secret] it is built on request, at the BigInt boundary
  /// (not constant time), so code on such fields does not read it.
  BigInt get modulus => _modulus ??= _limbsToBigInt(_m);
  BigInt? _modulus;

  /// Bytes of the modulus (public: the length, not the value).
  final int byteLength;

  /// True for [CtModField.secret]: the modulus itself is secret.
  final bool secretModulus;

  /// Number of limbs.
  final int limbs;

  final Int32List _m;
  final int _mInv; // -m^-1 mod 2^24
  final Int32List _r2; // R^2 mod m, R = 2^(24 * limbs)
  final Int32List _one; // R mod m (1 in Montgomery form)
  // m − 2 for inversion by Fermat (prime m): as a BigInt for a public
  // modulus (square-and-multiply on its bits), as big-endian bytes for a
  // secret one (constant-time exponentiation).
  final BigInt? _exponentInverse;
  final Uint8List? _exponentInverseBE;

  CtMod31? _m31; // 31-bit limbs for exponentiation, 64-bit platforms

  // Scratch buffers.
  final Int32List _t;
  final Int32List _u;
  final Int32List _zero;

  CtModField._(
    this._modulus,
    this.byteLength,
    this.secretModulus,
    this.limbs,
    this._m,
    this._mInv,
    this._r2,
    this._one,
    this._exponentInverse,
    this._exponentInverseBE,
  ) : _t = Int32List(limbs + 2),
      _u = Int32List(limbs),
      _zero = Int32List(limbs);

  factory CtModField(BigInt modulus) {
    if (modulus.isEven || modulus <= BigInt.one) {
      throw ArgumentError('modulus must be odd and greater than 1');
    }
    // One spare bit so that sums of two reduced values fit in the limbs.
    final limbs = (modulus.bitLength + 1 + _bits - 1) ~/ _bits;
    final m = _toLimbs(modulus, limbs);
    final b = BigInt.from(_base);
    final mInv = (b - modulus.modInverse(b)).toInt() % _base;
    final r = BigInt.one << (_bits * limbs);
    final r2 = _toLimbs((r * r) % modulus, limbs);
    final one = _toLimbs(r % modulus, limbs);
    return CtModField._(
      modulus,
      (modulus.bitLength + 7) >> 3,
      false,
      limbs,
      m,
      mInv,
      r2,
      one,
      modulus - BigInt.two,
      null,
    );
  }

  /// The field of a secret odd modulus given as big-endian bytes (an RSA
  /// prime, a candidate in key generation): set up without BigInt, in
  /// constant time for a given length — the limbs from the bytes, −m^-1 mod
  /// 2^24 by Newton's iteration, R mod m and R² mod m by modular doubling.
  /// Throws [ArgumentError] if the modulus is even or below 3 (which says
  /// nothing more than that the input was invalid).
  factory CtModField.secret(List<int> modulusBE) {
    final len = modulusBE.length;
    final limbs = (8 * len + 1 + _bits - 1) ~/ _bits; // public: the length
    final m = natFromBytesBE(modulusBE, limbs);
    final small = Int32List(limbs)..[0] = 3;
    if ((m[0] & 1) == 0 || natLess(m, small) == 1) {
      throw ArgumentError('modulus must be odd and greater than 1');
    }
    final mInv = (-_inverse24(m[0])) & _mask;
    final f = CtModField._(
      null,
      len,
      true,
      limbs,
      m,
      mInv,
      Int32List(limbs),
      Int32List(limbs),
      null,
      _minusTwoBE(modulusBE),
    );
    // 2^k mod m by k doublings of 1 (plain values: add is the same in any
    // representation). R = 2^(24·limbs).
    final x = Int32List(limbs)..[0] = 1;
    for (var k = 0; k < _bits * limbs; k++) {
      f.add(x, x, x);
    }
    f._one.setAll(0, x); // R mod m
    for (var k = 0; k < _bits * limbs; k++) {
      f.add(x, x, x);
    }
    f._r2.setAll(0, x); // R² mod m
    x.fillRange(0, limbs, 0);
    return f;
  }

  // x^-1 mod 2^24 for odd x: Newton's iteration doubles the correct low
  // bits (x·x ≡ 1 mod 8 to start: 3 → 6 → 12 → 24).
  static int _inverse24(int x) {
    var y = x;
    for (var i = 0; i < 3; i++) {
      y = (y * ((2 - ((x * y) & _mask)) & _mask)) & _mask;
    }
    return y;
  }

  // m − 2 as big-endian bytes of the same length, with fixed loops.
  static Uint8List _minusTwoBE(List<int> m) {
    final out = Uint8List(m.length);
    var borrow = 2;
    for (var i = m.length - 1; i >= 0; i--) {
      final v = (m[i] & 0xff) - borrow + 256; // in [0, 512)
      out[i] = v & 0xff;
      borrow = 1 - ctShr(v, 8);
    }
    return out;
  }

  /// 2^k mod m as [byteLength] little-endian bytes, by k modular doublings
  /// (constant time for a given k). For [CtMod31.secret].
  Uint8List pow2ModLE(int k) {
    final x = Int32List(limbs)..[0] = 1;
    for (var i = 0; i < k; i++) {
      add(x, x, x);
    }
    final out = Uint8List(byteLength);
    final be = natToBytesBE(x, byteLength);
    for (var i = 0; i < byteLength; i++) {
      out[i] = be[byteLength - 1 - i];
    }
    x.fillRange(0, limbs, 0);
    be.fillRange(0, byteLength, 0);
    return out;
  }

  /// The modulus as [byteLength] little-endian bytes.
  Uint8List modulusLE() {
    final be = natToBytesBE(_m, byteLength);
    final out = Uint8List.fromList(be.reversed.toList(growable: false));
    be.fillRange(0, byteLength, 0);
    return out;
  }

  static BigInt _limbsToBigInt(Int32List m) {
    var x = BigInt.zero;
    for (var i = m.length - 1; i >= 0; i--) {
      x = (x << _bits) + BigInt.from(m[i]);
    }
    return x;
  }

  /// A new element equal to zero.
  Int32List zero() => Int32List(limbs);

  /// A new element equal to one (Montgomery form).
  Int32List one() => Int32List.fromList(_one);

  /// Converts a BigInt (reduced modulo the modulus) to Montgomery form.
  Int32List fromBigInt(BigInt x) {
    final r = Int32List(limbs);
    mul(r, _toLimbs(x % modulus, limbs), _r2);
    return r;
  }

  /// Element from little-endian bytes, without BigInt (constant time for a
  /// fixed length). The value must be below 2^(24·[limbs]); it is reduced
  /// modulo the modulus.
  Int32List fromBytesLE(List<int> bytes) {
    if (bytes.length * 8 > _bits * limbs) {
      throw ArgumentError('too many bytes for this field');
    }
    final raw = Int32List(limbs);
    for (var i = 0; i < bytes.length; i++) {
      final bit = 8 * i;
      final limb = bit ~/ _bits;
      final off = bit - limb * _bits;
      // A byte never straddles limbs: 24 is a multiple of 8.
      raw[limb] |= (bytes[i] & 0xff) << off;
    }
    final r = Int32List(limbs);
    mul(r, raw, _r2);
    return r;
  }

  /// Element from big-endian bytes; see [fromBytesLE].
  Int32List fromBytesBE(List<int> bytes) =>
      fromBytesLE(bytes.reversed.toList(growable: false));

  /// Element from big-endian bytes of a value below 2^(48·[limbs]) (twice
  /// the width of an element: an RSA value reduced modulo a prime factor),
  /// reduced modulo the modulus. Constant time for a fixed length: the
  /// value is split as hi·R + lo, R = 2^(24·limbs), and hi·R is formed by
  /// one Montgomery product with R² mod m.
  Int32List fromBytesBEWide(List<int> bytes) {
    final half = 3 * limbs; // bytes in R
    if (bytes.length > 2 * half) {
      throw ArgumentError('too many bytes for this field');
    }
    if (bytes.length <= half) return fromBytesBE(bytes);
    final cut = bytes.length - half;
    final hi = fromBytesBE(bytes.sublist(0, cut)); // hi·R
    final lo = fromBytesBE(bytes.sublist(cut)); // lo·R
    final r = Int32List(limbs);
    mul(r, hi, _r2); // hi·R·R²·R^-1 = (hi·R)·R
    add(r, r, lo);
    hi.fillRange(0, limbs, 0);
    lo.fillRange(0, limbs, 0);
    return r;
  }

  /// The canonical value of [a] as [length] little-endian bytes (the value
  /// must fit). Constant time for a fixed length.
  Uint8List toBytesLE(Int32List a, int length) {
    final c = _canonical(a);
    final out = Uint8List(length);
    for (var i = 0; i < length; i++) {
      final bit = 8 * i;
      final limb = bit ~/ _bits;
      if (limb >= limbs) break;
      final off = bit - limb * _bits;
      out[i] = (c[limb] >> off) & 0xff;
    }
    return out;
  }

  /// Big-endian version of [toBytesLE].
  Uint8List toBytesBE(Int32List a, int length) =>
      Uint8List.fromList(toBytesLE(a, length).reversed.toList());

  /// 1 if the canonical value of [a] is odd, else 0.
  int isOdd(Int32List a) => _canonical(a)[0] & 1;

  Int32List _canonical(Int32List a) {
    final one = Int32List(limbs)..[0] = 1;
    final r = Int32List(limbs);
    mul(r, a, one);
    return r;
  }

  /// r = a^e for a public exponent [e] (branches on e only).
  void pow(Int32List r, Int32List a, BigInt e) {
    final acc = one();
    final base = Int32List.fromList(a);
    for (var i = e.bitLength - 1; i >= 0; i--) {
      sqr(acc, acc);
      if (((e >> i) & BigInt.one) == BigInt.one) {
        mul(acc, acc, base);
      }
    }
    copy(r, acc);
  }

  /// r = a^e for a secret exponent [e] given as big-endian bytes. Constant
  /// time for a given length of [e]: a fixed 4-bit window, the same
  /// squarings and multiplications for every e, and every window value read
  /// by scanning the whole table with arithmetic selection, so neither the
  /// branches nor the memory accesses depend on e. r may alias a.
  void powSecret(Int32List r, Int32List a, List<int> e) {
    if (_wide) {
      // 31-bit limbs on 64-bit platforms (ct_mod31.dart): converted in and
      // out through the canonical bytes, which costs a few products.
      final f = _m31 ??= secretModulus
          ? CtMod31.secret(modulusLE(), (k) => pow2ModLE(k))
          : CtMod31(modulus);
      final len = byteLength;
      final ab = toBytesLE(a, len);
      final x = f.fromBytesLE(ab);
      final y = Int64List(f.limbs);
      f.powSecret(y, x, e);
      final yb = f.toBytesLE(y, len);
      copy(r, fromBytesLE(yb));
      ab.fillRange(0, len, 0);
      yb.fillRange(0, len, 0);
      x.fillRange(0, x.length, 0);
      y.fillRange(0, y.length, 0);
      return;
    }
    final table = List<Int32List>.generate(16, (_) => Int32List(limbs));
    copy(table[0], _one);
    copy(table[1], a);
    for (var i = 2; i < 16; i++) {
      mul(table[i], table[i - 1], a);
    }
    final acc = one();
    final t = Int32List(limbs);
    for (var i = 0; i < e.length; i++) {
      final byte = e[i] & 0xff;
      for (var half = 0; half < 2; half++) {
        final w = half == 0 ? byte >> 4 : byte & 15;
        sqr(acc, acc);
        sqr(acc, acc);
        sqr(acc, acc);
        sqr(acc, acc);
        for (var j = 0; j < 16; j++) {
          // 1 if j == w: (j ^ w) is in 0 .. 15.
          select(t, table[j], t, 1 - (((j ^ w) + 15) >> 4));
        }
        mul(acc, acc, t);
      }
    }
    copy(r, acc);
    for (final x in table) {
      x.fillRange(0, limbs, 0);
    }
    t.fillRange(0, limbs, 0);
  }

  /// Converts back from Montgomery form.
  BigInt toBigInt(Int32List a) {
    final one = Int32List(limbs)..[0] = 1;
    final r = Int32List(limbs);
    mul(r, a, one);
    var x = BigInt.zero;
    for (var i = limbs - 1; i >= 0; i--) {
      x = (x << _bits) + BigInt.from(r[i]);
    }
    return x;
  }

  /// r = a * b (Montgomery product, CIOS). r may alias a or b.
  void mul(Int32List r, Int32List a, Int32List b) {
    assert(_count());
    if (_wide) {
      _mulWide(r, a, b);
    } else {
      _mulNarrow(r, a, b);
    }
  }

  void _mulWide(Int32List r, Int32List a, Int32List b) {
    final n = limbs;
    final t = _t;
    final m = _m;
    for (var j = 0; j < n + 2; j++) {
      t[j] = 0;
    }
    for (var i = 0; i < n; i++) {
      final ai = a[i];
      var carry = 0;
      for (var j = 0; j < n; j++) {
        final v = t[j] + ai * b[j] + carry;
        carry = v >> _bits;
        t[j] = v & _mask;
      }
      var v = t[n] + carry;
      t[n] = v & _mask;
      t[n + 1] = t[n + 1] + (v >> _bits);

      final u = (t[0] * _mInv) & _mask;
      v = t[0] + u * m[0];
      carry = v >> _bits;
      for (var j = 1; j < n; j++) {
        final w = t[j] + u * m[j] + carry;
        carry = w >> _bits;
        t[j - 1] = w & _mask;
      }
      v = t[n] + carry;
      t[n - 1] = v & _mask;
      t[n] = t[n + 1] + (v >> _bits);
      t[n + 1] = 0;
    }
    _reduceOnce(r, t, t[n]);
  }

  void _mulNarrow(Int32List r, Int32List a, Int32List b) {
    final n = limbs;
    final t = _t;
    final m = _m;
    for (var j = 0; j < n + 2; j++) {
      t[j] = 0;
    }
    for (var i = 0; i < n; i++) {
      final ai = a[i];
      var carry = 0;
      for (var j = 0; j < n; j++) {
        final v = t[j] + ai * b[j] + carry;
        carry = _hi(v);
        t[j] = v & _mask;
      }
      var v = t[n] + carry;
      carry = _hi(v);
      t[n] = v & _mask;
      t[n + 1] = t[n + 1] + carry;

      final u = (t[0] * _mInv) & _mask;
      v = t[0] + u * m[0];
      carry = _hi(v);
      for (var j = 1; j < n; j++) {
        final w = t[j] + u * m[j] + carry;
        carry = _hi(w);
        t[j - 1] = w & _mask;
      }
      v = t[n] + carry;
      carry = _hi(v);
      t[n - 1] = v & _mask;
      t[n] = t[n + 1] + carry;
      t[n + 1] = 0;
    }
    // t < 2m: subtract m once if t >= m.
    _reduceOnce(r, t, t[n]);
  }

  /// r = a * a.
  void sqr(Int32List r, Int32List a) => mul(r, a, a);

  /// r = a + b mod m.
  void add(Int32List r, Int32List a, Int32List b) {
    assert(_count());
    final n = limbs;
    final t = _t;
    var carry = 0;
    for (var j = 0; j < n; j++) {
      final v = a[j] + b[j] + carry; // in [0, 2^25)
      carry = ctShr(v, _bits);
      t[j] = v & _mask;
    }
    _reduceOnce(r, t, carry);
  }

  /// r = a - b mod m.
  void sub(Int32List r, Int32List a, Int32List b) {
    assert(_count());
    final n = limbs;
    final t = _t;
    var borrow = 0;
    for (var j = 0; j < n; j++) {
      final v = a[j] - b[j] - borrow + _base; // in [0, 2^25)
      final c = ctShr(v, _bits); // 1 if no borrow, 0 if borrow
      t[j] = v & _mask;
      borrow = 1 - c;
    }
    // If there was a borrow, add m back: t + m * borrow.
    var carry = 0;
    for (var j = 0; j < n; j++) {
      final v = t[j] + _m[j] * borrow + carry; // in [0, 2^25)
      carry = ctShr(v, _bits);
      r[j] = v & _mask;
    }
  }

  /// r = -a mod m.
  void neg(Int32List r, Int32List a) => sub(r, _zero, a);

  /// r = a^-1 (Fermat, for a prime modulus); 0 maps to 0. For a public
  /// modulus the exponent m − 2 is public, so branching on its bits leaks
  /// nothing about a; for a secret modulus ([CtModField.secret]) the
  /// constant-time [powSecret] is used.
  void inv(Int32List r, Int32List a) {
    final eBE = _exponentInverseBE;
    if (eBE != null) {
      // Secret modulus: its bits must not steer the computation.
      powSecret(r, a, eBE);
      return;
    }
    final e = _exponentInverse!;
    final acc = one();
    final base = Int32List.fromList(a);
    for (var i = e.bitLength - 1; i >= 0; i--) {
      sqr(acc, acc);
      if (((e >> i) & BigInt.one) == BigInt.one) {
        mul(acc, acc, base);
      }
    }
    copy(r, acc);
  }

  /// r = flag ? a : b, flag in {0, 1}, without branching.
  void select(Int32List r, Int32List a, Int32List b, int flag) {
    for (var j = 0; j < limbs; j++) {
      r[j] = b[j] + (a[j] - b[j]) * flag;
    }
  }

  void copy(Int32List r, Int32List a) {
    for (var j = 0; j < limbs; j++) {
      r[j] = a[j];
    }
  }

  /// 1 if a == 0, else 0, without branching.
  int isZero(Int32List a) {
    var acc = 0;
    for (var j = 0; j < limbs; j++) {
      acc |= a[j]; // limbs are < 2^24: bit operations are exact everywhere
    }
    // acc in [0, 2^24): acc - 1 is negative only for acc == 0.
    return ctIsNegative(acc - 1);
  }

  /// 1 if a == b, else 0.
  int equals(Int32List a, Int32List b) {
    var acc = 0;
    for (var j = 0; j < limbs; j++) {
      acc |= a[j] ^ b[j];
    }
    return ctIsNegative(acc - 1);
  }

  // r = t - m if (top, t) >= m else t; t has `limbs` limbs plus `top`.
  void _reduceOnce(Int32List r, Int32List t, int top) {
    final n = limbs;
    final s = _u;
    var borrow = 0;
    for (var j = 0; j < n; j++) {
      final v = t[j] - _m[j] - borrow + _base; // in [0, 2^25)
      final c = ctShr(v, _bits);
      s[j] = v & _mask;
      borrow = 1 - c;
    }
    // t >= m iff the subtraction did not borrow beyond the top limb.
    final keepT = borrow * (1 - top); // borrow and no top bit: t < m
    for (var j = 0; j < n; j++) {
      r[j] = s[j] + (t[j] - s[j]) * keepT;
    }
  }

  static Int32List _toLimbs(BigInt x, int n) {
    final r = Int32List(n);
    final mask = BigInt.from(_base - 1);
    for (var i = 0; i < n; i++) {
      r[i] = (x & mask).toInt();
      x = x >> _bits;
    }
    return r;
  }
}
