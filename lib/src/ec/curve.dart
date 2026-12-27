// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// The NIST prime curves P-256, P-384 and P-521 (SP 800-186, 3.2.1;
/// y^2 = x^3 − 3x + b over GF(p), prime order n, cofactor 1), written by
/// us: constant-time point arithmetic and scalar multiplication, SEC 1
/// point encoding with full validation, private keys (FIPS 186-5, A.4.2)
/// and ECDH (SP 800-56A, 5.7.1.2).
///
/// * Field and scalar arithmetic: [CtModField] (24-bit limbs, Montgomery
///   form, no branches or indices on secret values).
/// * Points: projective (X : Y : Z) with the complete addition formula of
///   Renes, Costello and Batina (EUROCRYPT 2016, Algorithm 1; a = −3 is a
///   multiplication by a constant done with additions). One formula for
///   every pair of points, the identity and doubling included.
/// * Scalar multiplication: the scalar is blinded as k + r·n with a fresh
///   64-bit r (same point, other bits each time), processed in fixed 4-bit
///   windows over a fixed number of digits; each table entry is read by
///   scanning the whole table; the input point gets a random Z. Only the
///   public result is converted back with a branch.
///
/// Curve constants: taken from SP 800-186 and checked against OpenSSL
/// (pyca/cryptography 41.0.7) by computing d·G for random d, and n·G = O.
library;

import 'dart:typed_data';

import '../foundation/big_int.dart';
import '../foundation/bytes.dart';
import '../foundation/os_random.dart';
import '../math/ct_mod.dart';

/// An invalid point, key or result.
final class EcException implements Exception {
  final String message;
  const EcException(this.message);
  @override
  String toString() => 'EcException: $message';
}

final class _P {
  final Int32List x, y, z;
  _P(int n) : x = Int32List(n), y = Int32List(n), z = Int32List(n);
}

/// One of the three curves.
final class EcCurve {
  /// 'P-256', 'P-384', 'P-521'.
  final String name;

  /// The SEC 2 name: 'secp256r1', 'secp384r1', 'secp521r1'.
  final String secName;

  /// The object identifier of the curve (RFC 5480).
  final String oid;

  final BigInt p, b, n, gx, gy;

  /// Bytes of a field element and of a scalar (32, 48, 66).
  final int fieldLength, scalarLength;

  final CtModField field, scalars;
  final Int32List _b3;
  final List<Int32List> _s;

  EcCurve._(
    this.name,
    this.secName,
    this.oid,
    String p,
    String b,
    String n,
    String gx,
    String gy,
  ) : p = BigInt.parse(p, radix: 16),
      b = BigInt.parse(b, radix: 16),
      n = BigInt.parse(n, radix: 16),
      gx = BigInt.parse(gx, radix: 16),
      gy = BigInt.parse(gy, radix: 16),
      fieldLength = (BigInt.parse(p, radix: 16).bitLength + 7) >> 3,
      scalarLength = (BigInt.parse(n, radix: 16).bitLength + 7) >> 3,
      field = CtModField(BigInt.parse(p, radix: 16)),
      scalars = CtModField(BigInt.parse(n, radix: 16)),
      _b3 = Int32List(0),
      _s = const [];

  // The constructor above cannot compute in Montgomery form; this one can.
  EcCurve._init(EcCurve c)
    : name = c.name,
      secName = c.secName,
      oid = c.oid,
      p = c.p,
      b = c.b,
      n = c.n,
      gx = c.gx,
      gy = c.gy,
      fieldLength = c.fieldLength,
      scalarLength = c.scalarLength,
      field = c.field,
      scalars = c.scalars,
      _b3 = c.field.fromBigInt(c.b * BigInt.from(3) % c.p),
      _s = List.generate(12, (_) => Int32List(c.field.limbs));

  /// P-256 (secp256r1, prime256v1).
  static final EcCurve p256 = EcCurve._init(
    EcCurve._(
      'P-256',
      'secp256r1',
      '1.2.840.10045.3.1.7',
      'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff',
      '5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b',
      'ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551',
      '6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296',
      '4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5',
    ),
  );

  /// P-384 (secp384r1).
  static final EcCurve p384 = EcCurve._init(
    EcCurve._(
      'P-384',
      'secp384r1',
      '1.3.132.0.34',
      'fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffff'
          'ffff0000000000000000ffffffff',
      'b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656'
          '398d8a2ed19d2a85c8edd3ec2aef',
      'ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a'
          '0db248b0a77aecec196accc52973',
      'aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502'
          'f25dbf55296c3a545e3872760ab7',
      '3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60'
          'b1ce1d7e819d7a431d7c90ea0e5f',
    ),
  );

  /// P-521 (secp521r1).
  static final EcCurve p521 = EcCurve._init(
    EcCurve._(
      'P-521',
      'secp521r1',
      '1.3.132.0.35',
      '1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff'
          'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
      '51953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156'
          '193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00',
      '1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa5'
          '1868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409',
      'c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa1'
          '4b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66',
      '11839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c9'
          '7ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650',
    ),
  );

  static List<EcCurve> get all => [p256, p384, p521];

  /// By 'P-256', 'secp256r1', 'prime256v1' and so on (any case), or null.
  static EcCurve? byName(String name) {
    final s = name.toLowerCase();
    for (final c in all) {
      if (s == c.name.toLowerCase() || s == c.secName) return c;
    }
    return s == 'prime256v1' ? p256 : null;
  }

  /// By object identifier, or null.
  static EcCurve? byOid(String oid) {
    for (final c in all) {
      if (oid == c.oid) return c;
    }
    return null;
  }

  /// Length of an uncompressed SEC 1 point (0x04 || x || y).
  int get pointLength => 1 + 2 * fieldLength;

  // ------------------------------------------------------------ keys

  /// [d] as exactly [scalarLength] big-endian bytes if 1 <= d < n (a
  /// shorter or longer input with leading zeros is accepted); otherwise
  /// throws [EcException]. Constant time for a given input length.
  Uint8List checkPrivateKey(List<int> d) {
    final out = Uint8List(scalarLength);
    var extra = 0;
    final skip = d.length - scalarLength;
    for (var i = 0; i < d.length; i++) {
      if (i < skip) {
        extra |= d[i];
      } else {
        out[i - skip] = d[i];
      }
    }
    final ok =
        ctEqualInt(extra, 0) &
        (1 - _isZeroBytes(out)) &
        _lessThan(out, _nBytes);
    if (ok != 1) {
      zeroize(out);
      throw const EcException('private key out of range');
    }
    return out;
  }

  /// A new private key: FIPS 186-5, A.4.2 (rejection sampling), the
  /// candidate's bits above n's length cleared.
  Uint8List generatePrivateKey({RandomBytes? random}) {
    final r = random ?? OsRandom.instance;
    final topBits = n.bitLength - 8 * (scalarLength - 1);
    final mask = (1 << topBits) - 1;
    while (true) {
      final c = r.nextBytes(scalarLength);
      c[0] &= mask;
      // c in [0, 2^bits); accept if c <= n − 2, then d = c + 1.
      if (_lessThan(c, _nMinus1Bytes) == 1) {
        _addOne(c);
        return c;
      }
      zeroize(c);
    }
  }

  /// The public point d·G, uncompressed (or [compressed]) SEC 1.
  Uint8List publicKey(List<int> d, {bool compressed = false}) {
    final k = checkPrivateKey(d);
    final g = _P(field.limbs);
    field.copy(g.x, field.fromBigInt(gx));
    field.copy(g.y, field.fromBigInt(gy));
    field.copy(g.z, field.one());
    final r = _mulSecret(g, k);
    zeroize(k);
    return _encode(r, compressed);
  }

  /// ECDH (SP 800-56A, 5.7.1.2): the x-coordinate of d·Q, [fieldLength]
  /// bytes. [peer] is checked in full (on the curve, coordinates in range;
  /// the cofactor is 1, so every point on the curve but the identity is in
  /// the group); the identity as a result is refused.
  Uint8List ecdh(List<int> d, List<int> peer) {
    final q = _decode(peer);
    final k = checkPrivateKey(d);
    final r = _mulSecret(q, k);
    zeroize(k);
    if (field.isZero(r.z) == 1) throw const EcException('ECDH result is O');
    final zi = field.zero();
    field.inv(zi, r.z);
    final x = field.zero();
    field.mul(x, r.x, zi);
    final out = field.toBytesBE(x, fieldLength);
    for (final t in [r.x, r.y, r.z, zi, x]) {
      t.fillRange(0, t.length, 0);
    }
    return out;
  }

  /// [point] (uncompressed, compressed or hybrid is refused) checked in
  /// full and returned uncompressed; throws [EcException] if invalid.
  Uint8List validatePoint(List<int> point) => _encode(_decode(point), false);

  /// [point] in compressed form (0x02/0x03 || x).
  Uint8List compressPoint(List<int> point) => _encode(_decode(point), true);

  // ------------------------------------------------------- internals

  late final Uint8List _nBytes = bigIntToBytes(n, scalarLength);
  late final Uint8List _nMinus1Bytes = bigIntToBytes(
    n - BigInt.one,
    scalarLength,
  );

  // 1 if a < b (same length, big-endian), without branching on values.
  static int _lessThan(List<int> a, List<int> b) {
    var borrow = 0;
    for (var i = a.length - 1; i >= 0; i--) {
      borrow = ctIsNegative(a[i] - b[i] - borrow);
    }
    return borrow;
  }

  static int _isZeroBytes(List<int> a) {
    var acc = 0;
    for (final v in a) {
      acc |= v;
    }
    return ctEqualInt(acc, 0);
  }

  static void _addOne(Uint8List c) {
    var carry = 1;
    for (var i = c.length - 1; i >= 0; i--) {
      final v = c[i] + carry;
      c[i] = v & 0xff;
      carry = v >> 8;
    }
  }

  // k·P for a secret k (scalarLength bytes, 1 <= k < n).
  _P _mulSecret(_P point, Uint8List k) {
    final f = field;
    final nl = f.limbs;
    // Blinded scalar k + r·n, r in [2^63, 2^64): scalarLength + 8 bytes
    // (+ 1 for the carry), computed bytewise with fixed loops.
    final r = osRandomBytes(8)..[0] |= 0x80;
    final len = scalarLength + 9;
    final kb = Uint8List(len);
    final nb = _nBytes;
    // kb = r * n
    for (var i = 7; i >= 0; i--) {
      var carry = 0;
      for (var j = scalarLength - 1; j >= 0; j--) {
        final pos = len - 1 - (7 - i) - (scalarLength - 1 - j);
        final v = kb[pos] + r[i] * nb[j] + carry;
        kb[pos] = v & 0xff;
        carry = v >> 8;
      }
      var pos = len - 1 - (7 - i) - scalarLength;
      while (pos >= 0) {
        final v = kb[pos] + carry;
        kb[pos] = v & 0xff;
        carry = v >> 8;
        pos--;
      }
    }
    // kb += k
    var carry = 0;
    for (var j = scalarLength - 1; j >= 0; j--) {
      final pos = len - scalarLength + j;
      final v = kb[pos] + k[j] + carry;
      kb[pos] = v & 0xff;
      carry = v >> 8;
    }
    for (var pos = len - scalarLength - 1; pos >= 0; pos--) {
      final v = kb[pos] + carry;
      kb[pos] = v & 0xff;
      carry = v >> 8;
    }
    zeroize(r);

    // Input point with a random Z.
    final base = _P(nl);
    final lambda = _randomNonZeroField();
    f.mul(base.x, point.x, lambda);
    f.mul(base.y, point.y, lambda);
    f.mul(base.z, point.z, lambda);
    lambda.fillRange(0, nl, 0);

    // T[i] = i·P, i = 0..15; T[0] = O = (0 : 1 : 0).
    final table = List.generate(16, (_) => _P(nl));
    f.copy(table[0].y, f.one());
    _copyP(table[1], base);
    for (var i = 2; i < 16; i++) {
      _add(table[i], table[i - 1], base);
    }
    final acc = _P(nl);
    f.copy(acc.y, f.one());
    final sel = _P(nl);
    for (var i = 0; i < len; i++) {
      for (final d in [kb[i] >> 4, kb[i] & 15]) {
        _add(acc, acc, acc);
        _add(acc, acc, acc);
        _add(acc, acc, acc);
        _add(acc, acc, acc);
        _lookup(sel, table, d);
        _add(acc, acc, sel);
      }
    }
    zeroize(kb);
    for (final t in table) {
      _wipeP(t);
    }
    _wipeP(sel);
    _wipeP(base);
    return acc;
  }

  Int32List _randomNonZeroField() {
    while (true) {
      final b = osRandomBytes(fieldLength + 8);
      // Reduced without BigInt (whose time depends on the value).
      final v = field.fromBytesBEWide(b);
      zeroize(b);
      if (field.isZero(v) == 0) return v;
    }
  }

  void _lookup(_P r, List<_P> table, int d) {
    final nl = field.limbs;
    for (var j = 0; j < nl; j++) {
      r.x[j] = 0;
      r.y[j] = 0;
      r.z[j] = 0;
    }
    for (var i = 0; i < table.length; i++) {
      final eq = ctEqualInt(i, d);
      final t = table[i];
      for (var j = 0; j < nl; j++) {
        r.x[j] += t.x[j] * eq;
        r.y[j] += t.y[j] * eq;
        r.z[j] += t.z[j] * eq;
      }
    }
  }

  void _copyP(_P r, _P a) {
    field.copy(r.x, a.x);
    field.copy(r.y, a.y);
    field.copy(r.z, a.z);
  }

  static void _wipeP(_P a) {
    a.x.fillRange(0, a.x.length, 0);
    a.y.fillRange(0, a.y.length, 0);
    a.z.fillRange(0, a.z.length, 0);
  }

  // r = −3·v.
  void _mulA(Int32List r, Int32List v) {
    final t = _s[9];
    field.add(t, v, v);
    field.add(t, t, v);
    field.neg(r, t);
  }

  /// r = p + q (complete; Renes–Costello–Batina 2016, Algorithm 1).
  /// r may alias p and q.
  void _add(_P r, _P p, _P q) {
    final f = field, s = _s;
    final t0 = s[0], t1 = s[1], t2 = s[2], t3 = s[3], t4 = s[4], t5 = s[5];
    final x3 = s[6], y3 = s[7], z3 = s[8];
    final x1 = p.x, y1 = p.y, z1 = p.z, x2 = q.x, y2 = q.y, z2 = q.z;
    f.mul(t0, x1, x2);
    f.mul(t1, y1, y2);
    f.mul(t2, z1, z2);
    f.add(t3, x1, y1);
    f.add(t4, x2, y2);
    f.mul(t3, t3, t4);
    f.add(t4, t0, t1);
    f.sub(t3, t3, t4);
    f.add(t4, x1, z1);
    f.add(t5, x2, z2);
    f.mul(t4, t4, t5);
    f.add(t5, t0, t2);
    f.sub(t4, t4, t5);
    f.add(t5, y1, z1);
    f.add(x3, y2, z2);
    f.mul(t5, t5, x3);
    f.add(x3, t1, t2);
    f.sub(t5, t5, x3);
    _mulA(z3, t4);
    f.mul(x3, _b3, t2);
    f.add(z3, x3, z3);
    f.sub(x3, t1, z3);
    f.add(z3, t1, z3);
    f.mul(y3, x3, z3);
    f.add(t1, t0, t0);
    f.add(t1, t1, t0);
    _mulA(t2, t2);
    f.mul(t4, _b3, t4);
    f.add(t1, t1, t2);
    f.sub(t2, t0, t2);
    _mulA(t2, t2);
    f.add(t4, t4, t2);
    f.mul(t0, t1, t4);
    f.add(y3, y3, t0);
    f.mul(t0, t5, t4);
    f.mul(x3, t3, x3);
    f.sub(x3, x3, t0);
    f.mul(t0, t3, t1);
    f.mul(z3, t5, z3);
    f.add(z3, z3, t0);
    f.copy(r.x, x3);
    f.copy(r.y, y3);
    f.copy(r.z, z3);
  }

  /// u1·G + u2·Q for public u1, u2 and Q (ECDSA verification); null for
  /// O. Everything here is public, so this uses Shamir's trick (one chain
  /// of doublings, 4-bit windows of both scalars) without blinding, and
  /// skips additions of zero digits.
  (BigInt, BigInt)? mulAddPublic(BigInt u1, BigInt u2, Uint8List q) {
    final f = field, nl = f.limbs;
    final g = _P(nl);
    f.copy(g.x, f.fromBigInt(gx));
    f.copy(g.y, f.fromBigInt(gy));
    f.copy(g.z, f.one());
    final qp = _decode(q);
    List<_P> multiples(_P base) {
      final t = List.generate(16, (_) => _P(nl));
      f.copy(t[0].y, f.one());
      _copyP(t[1], base);
      for (var i = 2; i < 16; i++) {
        _add(t[i], t[i - 1], base);
      }
      return t;
    }

    final tg = multiples(g), tq = multiples(qp);
    final a = bigIntToBytes(u1 % n, scalarLength);
    final b = bigIntToBytes(u2 % n, scalarLength);
    final acc = _P(nl);
    f.copy(acc.y, f.one());
    for (var i = 0; i < scalarLength; i++) {
      for (final shift in [4, 0]) {
        _add(acc, acc, acc);
        _add(acc, acc, acc);
        _add(acc, acc, acc);
        _add(acc, acc, acc);
        final da = (a[i] >> shift) & 15, db = (b[i] >> shift) & 15;
        if (da != 0) _add(acc, acc, tg[da]);
        if (db != 0) _add(acc, acc, tq[db]);
      }
    }
    if (f.isZero(acc.z) == 1) return null;
    final zi = f.zero();
    f.inv(zi, acc.z);
    final x = f.zero(), y = f.zero();
    f.mul(x, acc.x, zi);
    f.mul(y, acc.y, zi);
    return (f.toBigInt(x), f.toBigInt(y));
  }

  /// x-coordinate of k·G (affine) as an integer; for ECDSA signing. k is
  /// secret, scalarLength bytes, 1 <= k < n.
  Int32List mulBaseX(Uint8List k) {
    final g = _P(field.limbs);
    field.copy(g.x, field.fromBigInt(gx));
    field.copy(g.y, field.fromBigInt(gy));
    field.copy(g.z, field.one());
    final r = _mulSecret(g, k);
    final zi = field.zero();
    field.inv(zi, r.z);
    final x = field.zero();
    field.mul(x, r.x, zi);
    _wipeP(r);
    zi.fillRange(0, zi.length, 0);
    return x;
  }

  // SEC 1, 2.3.4 with full validation (SP 800-56A, 5.6.2.3.3).
  _P _decode(List<int> e) {
    final f = field;
    if (e.isEmpty) throw const EcException('empty point');
    final BigInt x, y;
    if (e[0] == 4 && e.length == pointLength) {
      x = bigIntFromBytes(e.sublist(1, 1 + fieldLength));
      y = bigIntFromBytes(e.sublist(1 + fieldLength));
      if (x >= p || y >= p) throw const EcException('coordinate >= p');
      final lhs = y * y % p;
      final rhs = (x * x * x - BigInt.from(3) * x + b) % p;
      if (lhs != rhs) throw const EcException('point not on the curve');
    } else if ((e[0] == 2 || e[0] == 3) && e.length == 1 + fieldLength) {
      x = bigIntFromBytes(e.sublist(1));
      if (x >= p) throw const EcException('coordinate >= p');
      final rhs = (x * x * x - BigInt.from(3) * x + b) % p;
      // p ≡ 3 (mod 4) for the three curves.
      var r = rhs.modPow((p + BigInt.one) >> 2, p);
      if (r * r % p != rhs) throw const EcException('point not on the curve');
      if (r.isOdd != (e[0] == 3)) r = (p - r) % p;
      y = r;
    } else {
      throw const EcException('bad point encoding');
    }
    final pt = _P(f.limbs);
    f.copy(pt.x, f.fromBigInt(x));
    f.copy(pt.y, f.fromBigInt(y));
    f.copy(pt.z, f.one());
    return pt;
  }

  Uint8List _encode(_P r, bool compressed) {
    final f = field;
    if (f.isZero(r.z) == 1) throw const EcException('point at infinity');
    final zi = f.zero();
    f.inv(zi, r.z);
    final x = f.zero(), y = f.zero();
    f.mul(x, r.x, zi);
    f.mul(y, r.y, zi);
    final xb = f.toBytesBE(x, fieldLength);
    final Uint8List out;
    if (compressed) {
      out = Uint8List(1 + fieldLength)
        ..[0] = 2 + f.isOdd(y)
        ..setRange(1, 1 + fieldLength, xb);
    } else {
      out = Uint8List(pointLength)
        ..[0] = 4
        ..setRange(1, 1 + fieldLength, xb)
        ..setRange(1 + fieldLength, pointLength, f.toBytesBE(y, fieldLength));
    }
    _wipeP(r);
    return out;
  }
}
