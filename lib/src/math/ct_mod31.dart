// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Montgomery arithmetic with 31-bit limbs for the VM and dart2wasm (64-bit
/// ints), used by [CtModField] for exponentiation, where almost all the
/// time of RSA and of primality tests goes: about 1.7 times fewer limb
/// products than the 24-bit limbs that every platform shares.
///
/// Why 31 bits: a limb product is below 2^62, and t + a·b + carry stays
/// below 2^63, so the 64-bit arithmetic never overflows. Constant time as
/// [CtModField]: the same operations and memory accesses for every value.
/// Not for dart2js (whose ints are not 64-bit); callers check `wideInt`.
library;

import 'dart:typed_data';

const int _bits = 31;
const int _base = 1 << _bits;
const int _mask = _base - 1;

/// The modulus' field in 31-bit limbs; values are converted in and out as
/// little-endian bytes of their canonical value.
final class CtMod31 {
  /// The modulus when the field was made from a BigInt; null for
  /// [CtMod31.secret].
  final BigInt? modulus;
  final int limbs;
  final Int64List _m;
  final int _mInv;
  final Int64List _r2, _one;
  final Int64List _t;

  CtMod31._(this.modulus, this.limbs, this._m, this._mInv, this._r2, this._one)
    : _t = Int64List(limbs + 2),
      _w = Int64List(2 * limbs + 2),
      _s = Int64List(limbs);

  final Int64List _w, _s;

  factory CtMod31(BigInt modulus) {
    final limbs = (modulus.bitLength + 1 + _bits - 1) ~/ _bits;
    final b = BigInt.from(_base);
    final mInv = (b - modulus.modInverse(b)).toInt() % _base;
    final r = BigInt.one << (_bits * limbs);
    return CtMod31._(
      modulus,
      limbs,
      _toLimbs(modulus, limbs),
      mInv,
      _toLimbs((r * r) % modulus, limbs),
      _toLimbs(r % modulus, limbs),
    );
  }

  /// The field of a secret modulus [mLE] (little-endian bytes), set up
  /// without BigInt in constant time for a given length: [pow2LE] gives
  /// 2^k mod m as little-endian bytes ([CtModField.pow2ModLE]), and
  /// −m^-1 mod 2^31 comes from Newton's iteration.
  factory CtMod31.secret(Uint8List mLE, Uint8List Function(int k) pow2LE) {
    final limbs = (8 * mLE.length + 1 + _bits - 1) ~/ _bits; // public
    final m = _pack(mLE, limbs);
    final m0 = m[0];
    var y = m0; // y·m0 ≡ 1 mod 8; each step doubles the correct bits
    for (var i = 0; i < 4; i++) {
      y = (y * ((2 - ((m0 * y) & _mask)) & _mask)) & _mask;
    }
    final one = pow2LE(_bits * limbs), r2 = pow2LE(2 * _bits * limbs);
    final f = CtMod31._(
      null,
      limbs,
      m,
      (-y) & _mask,
      _pack(r2, limbs),
      _pack(one, limbs),
    );
    one.fillRange(0, one.length, 0);
    r2.fillRange(0, r2.length, 0);
    return f;
  }

  // Little-endian bytes into 31-bit limbs (no conversion to Montgomery
  // form); the same steps for every value of a given length.
  static Int64List _pack(List<int> bytes, int limbs) {
    final raw = Int64List(limbs);
    for (var i = 0; i < bytes.length; i++) {
      final bit = 8 * i;
      final limb = bit ~/ _bits, off = bit - limb * _bits;
      final v = bytes[i] & 0xff;
      raw[limb] |= (v << off) & _mask;
      if (off > _bits - 8 && limb + 1 < limbs) {
        raw[limb + 1] |= v >> (_bits - off);
      }
    }
    return raw;
  }

  static Int64List _toLimbs(BigInt x, int n) {
    final r = Int64List(n);
    final mask = BigInt.from(_mask);
    for (var i = 0; i < n; i++) {
      r[i] = (x & mask).toInt();
      x = x >> _bits;
    }
    return r;
  }

  /// Montgomery form of the value in little-endian [bytes] (below the
  /// modulus). Constant time for a given length.
  Int64List fromBytesLE(List<int> bytes) {
    final raw = Int64List(limbs);
    for (var i = 0; i < bytes.length; i++) {
      final bit = 8 * i;
      final limb = bit ~/ _bits, off = bit - limb * _bits;
      final v = bytes[i] & 0xff;
      raw[limb] |= (v << off) & _mask;
      // the part of the byte that does not fit goes to the next limb
      if (off > _bits - 8 && limb + 1 < limbs) {
        raw[limb + 1] |= v >> (_bits - off);
      }
    }
    final r = Int64List(limbs);
    mul(r, raw, _r2);
    raw.fillRange(0, limbs, 0);
    return r;
  }

  /// The canonical value of [a] as [length] little-endian bytes.
  Uint8List toBytesLE(Int64List a, int length) {
    final c = Int64List(limbs);
    final one = Int64List(limbs)..[0] = 1;
    mul(c, a, one); // out of Montgomery form
    final out = Uint8List(length);
    for (var i = 0; i < length; i++) {
      final bit = 8 * i;
      final limb = bit ~/ _bits, off = bit - limb * _bits;
      if (limb >= limbs) break;
      var v = c[limb] >> off;
      if (off > _bits - 8 && limb + 1 < limbs) {
        v |= c[limb + 1] << (_bits - off);
      }
      out[i] = v & 0xff;
    }
    c.fillRange(0, limbs, 0);
    return out;
  }

  Int64List one() => Int64List.fromList(_one);

  /// r = a·b·R^-1 mod m (CIOS). r may alias a or b.
  void mul(Int64List r, Int64List a, Int64List b) {
    final n = limbs, t = _t, m = _m;
    t.fillRange(0, n + 2, 0);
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
      t[n + 1] += v >> _bits;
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
    // t < 2m: subtract m once, keep t if that borrows (and no top bit).
    var borrow = 0;
    final s = _s;
    for (var j = 0; j < n; j++) {
      final v = t[j] - m[j] - borrow;
      borrow = (v >> 63) & 1;
      s[j] = v & _mask;
    }
    final keepT = borrow * (1 - t[n]);
    for (var j = 0; j < n; j++) {
      r[j] = s[j] + (t[j] - s[j]) * keepT;
    }
  }

  /// r = a²·R^-1 mod m: the n(n−1)/2 cross products once, doubled, plus
  /// the squares, then a separate Montgomery reduction (about a quarter
  /// fewer limb products than [mul]). r may alias a.
  void sqr(Int64List r, Int64List a) {
    final n = limbs, w = _w, m = _m;
    w.fillRange(0, 2 * n + 2, 0);
    // cross products a_i·a_j, i < j
    for (var i = 0; i < n; i++) {
      final ai = a[i];
      var carry = 0;
      for (var j = i + 1; j < n; j++) {
        final v = w[i + j] + ai * a[j] + carry;
        w[i + j] = v & _mask;
        carry = v >> _bits;
      }
      w[i + n] = carry;
    }
    // ·2
    var carry = 0;
    for (var k = 0; k < 2 * n; k++) {
      final v = (w[k] << 1) + carry;
      w[k] = v & _mask;
      carry = v >> _bits;
    }
    w[2 * n] = carry;
    // + a_i²
    carry = 0;
    for (var i = 0; i < n; i++) {
      var v = w[2 * i] + a[i] * a[i] + carry;
      w[2 * i] = v & _mask;
      carry = v >> _bits;
      v = w[2 * i + 1] + carry;
      w[2 * i + 1] = v & _mask;
      carry = v >> _bits;
    }
    w[2 * n] += carry;
    // Montgomery reduction: n steps, each adds u·m·2^(31i); the carry of a
    // step is added to the next limb, which may then exceed 31 bits until
    // it is normalised (it stays far below 2^62).
    for (var i = 0; i < n; i++) {
      final u = (w[i] * _mInv) & _mask;
      carry = 0;
      for (var j = 0; j < n; j++) {
        final v = w[i + j] + u * m[j] + carry;
        w[i + j] = v & _mask;
        carry = v >> _bits;
      }
      w[i + n] += carry;
    }
    // normalise the upper half into t (n + 1 limbs)
    final t = _t;
    carry = 0;
    for (var k = 0; k <= n; k++) {
      final v = w[n + k] + carry;
      t[k] = v & _mask;
      carry = v >> _bits;
    }
    var borrow = 0;
    final s = _s;
    for (var j = 0; j < n; j++) {
      final v = t[j] - m[j] - borrow;
      borrow = (v >> 63) & 1;
      s[j] = v & _mask;
    }
    final keepT = borrow * (1 - t[n]); // the value is below 2m: t[n] is 0 or 1
    for (var j = 0; j < n; j++) {
      r[j] = s[j] + (t[j] - s[j]) * keepT;
    }
  }

  /// r = a^e for a secret exponent [e] (big-endian bytes): a fixed 4-bit
  /// window, every table entry read by a full scan with arithmetic
  /// selection.
  void powSecret(Int64List r, Int64List a, List<int> e) {
    final n = limbs;
    final table = List<Int64List>.generate(16, (_) => Int64List(n));
    table[0].setAll(0, _one);
    table[1].setAll(0, a);
    for (var i = 2; i < 16; i++) {
      mul(table[i], table[i - 1], a);
    }
    final acc = one();
    final t = Int64List(n);
    for (var i = 0; i < e.length; i++) {
      final byte = e[i] & 0xff;
      for (var half = 0; half < 2; half++) {
        final w = half == 0 ? byte >> 4 : byte & 15;
        sqr(acc, acc);
        sqr(acc, acc);
        sqr(acc, acc);
        sqr(acc, acc);
        t.fillRange(0, n, 0);
        for (var j = 0; j < 16; j++) {
          final eq = 1 - (((j ^ w) + 15) >> 4); // 1 iff j == w
          final tj = table[j];
          for (var k = 0; k < n; k++) {
            t[k] += tj[k] * eq;
          }
        }
        mul(acc, acc, t);
      }
    }
    r.setAll(0, acc);
    for (final x in table) {
      x.fillRange(0, n, 0);
    }
    t.fillRange(0, n, 0);
    acc.fillRange(0, n, 0);
  }
}
