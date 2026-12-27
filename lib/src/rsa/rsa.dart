// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// RSA keys and the RSA primitives (RFC 8017, 5), written by us.
///
/// * Public operation: x^e mod n in Montgomery form ([CtModField]).
/// * Private operation: CRT (RFC 8017, 5.1.2, 2.b), each half in the field
///   of its prime with a fresh random blinding value r (the message is
///   multiplied by r^e and the result by r^-1, Fermat inverse in the prime
///   field) and a blinded exponent d_P + k·(P − 1) with a fresh 64-bit k,
///   raised with the constant-time fixed-window exponentiation; the halves
///   are recombined in constant time and the result is checked with the
///   public exponent before it is released (no faulty signature leaves).
/// * Inputs are exactly k bytes (the modulus length) and below n.
/// * Key generation: FIPS 186-5, A.1.3 (random probable primes) with the
///   Miller–Rabin rounds of Table B.1 for error probability 2^-112 or less,
///   e = 65537, |p − q| > 2^(nlen/2 − 100), d > 2^(nlen/2).
/// * No BigInt on secret values: the checks of a private key, d, the CRT
///   values, and every step of key generation (bounds, trial division,
///   gcd(c − 1, e), Miller–Rabin, λ(n)) work on fixed-length numbers in
///   constant time (ct_nat.dart, [CtModField.secret]). A candidate that is
///   refused is discarded, so only the number of tries can be seen.
///
/// BigInt is used for public values and at the boundary: keys come in and
/// go out as integers, and converting a secret BigInt to bytes of its
/// length reveals nothing beyond that length, which the key encoding shows
/// anyway.
library;

import 'dart:typed_data';

import '../foundation/big_int.dart';
import '../foundation/bytes.dart';
import '../foundation/os_random.dart';
import '../keys/key_types.dart';
import '../math/ct_mod.dart';
import '../math/ct_nat.dart';

/// An invalid RSA key or input.
final class RsaException implements Exception {
  final String message;
  const RsaException(this.message);
  @override
  String toString() => 'RsaException: $message';
}

/// An RSA public key (n, e).
final class RsaPublicKey implements PublicKeyData {
  final BigInt n, e;

  RsaPublicKey(this.n, this.e) {
    if (n.isNegative || n.isEven || n.bitLength < 512) {
      throw const RsaException('RSA modulus must be odd, 512 bits or more');
    }
    if (e.isEven || e < BigInt.from(3) || e >= n) {
      throw const RsaException('RSA public exponent out of range');
    }
  }

  /// Bits of n.
  int get bits => n.bitLength;

  /// k: bytes of n.
  int get length => (n.bitLength + 7) >> 3;

  late final CtModField _fn = CtModField(n);

  /// RSAEP / RSAVP1 (RFC 8017, 5.1.1 and 5.2.2): x^e mod n for x of
  /// exactly [length] bytes with x < n; null otherwise.
  Uint8List? publicOp(List<int> x) {
    if (x.length != length) return null;
    if (bigIntFromBytes(x) >= n) return null;
    final f = _fn;
    final t = f.zero();
    f.pow(t, f.fromBytesBE(x), e);
    return f.toBytesBE(t, length);
  }

  @override
  bool operator ==(Object other) =>
      other is RsaPublicKey && other.n == n && other.e == e;

  @override
  int get hashCode => Object.hash(n, e);
}

/// An RSA private key with its CRT values (RFC 8017, 3.2, second form).
final class RsaPrivateKey implements PrivateKeyData {
  final BigInt n, e, d, p, q, dp, dq, qinv;

  /// Checks the key: p and q odd primes' products give n, e·d ≡ 1 modulo
  /// λ(n) = lcm(p − 1, q − 1), and the CRT values. Primality itself is not
  /// re-proved; a key whose p or q is not prime fails the e·d check with
  /// overwhelming probability or makes every operation fail its own check.
  RsaPrivateKey({
    required this.n,
    required this.e,
    required this.d,
    required this.p,
    required this.q,
    required this.dp,
    required this.dq,
    required this.qinv,
  }) {
    publicKey; // checks n and e (public)
    switch (_check()) {
      case 1:
        throw const RsaException('RSA key: n is not p·q');
      case 2:
        throw const RsaException('RSA key: p = q');
      case 3:
        throw const RsaException('RSA key: e·d is not 1 modulo λ(n)');
      case 4:
        throw const RsaException('RSA key: wrong CRT exponents');
      case 5:
        throw const RsaException('RSA key: wrong CRT coefficient');
    }
  }

  // All checks on fixed-length numbers of the length of n, computed in
  // full before the first failure is reported: 0 if the key is consistent,
  // else the number of the first failed check (only an invalid key learns
  // which).
  int _check() {
    final k = (n.bitLength + 7) >> 3; // public
    final l = natLimbs(k);
    // p, q and the CRT values in containers of the primes' length (public:
    // the lengths of the stored integers), d and n in that of n.
    final kp =
        ((p.bitLength > q.bitLength ? p.bitLength : q.bitLength) + 7) >> 3;
    final lh = natLimbs(kp < k ? kp : k);
    final lenH = 3 * lh;
    Int32List v(BigInt x, int limbs, int bytes) {
      if (x.isNegative || x.bitLength > 8 * bytes) {
        return Int32List(limbs); // zero: makes the checks fail
      }
      return natFromBytesBE(bigIntToBytes(x, bytes), limbs);
    }

    final nn = v(n, l, k), ee = v(e, l, k), dd = v(d, l, k);
    final pp = v(p, lh, lenH), qq = v(q, lh, lenH);
    final dP = v(dp, lh, lenH), dQ = v(dq, lh, lenH), qi = v(qinv, lh, lenH);
    // e is public: in the primes' containers when it fits, else in n's.
    final eh = e.bitLength <= 8 * lenH ? v(e, lh, lenH) : ee;
    Int32List small(int x, int limbs) => Int32List(limbs)..[0] = x;
    final p1 = Int32List(lh), q1 = Int32List(lh);
    natSub(p1, pp, small(1, lh));
    natSub(q1, qq, small(1, lh));
    // n = p·q, p and q odd and at least 3
    final pq = Int32List(2 * lh);
    natMul(pq, pp, qq);
    final okN =
        natEquals(natResize(pq, 2 * l), natResize(nn, 2 * l)) &
        pp[0] &
        qq[0] &
        (1 - natLess(pp, small(3, lh))) &
        (1 - natLess(qq, small(3, lh)));
    final okDistinct = 1 - natEquals(pp, qq);
    // a·b mod m == 1
    int productIsOne(Int32List a, Int32List b, Int32List m) {
      final ab = Int32List(a.length + b.length);
      final quo = Int32List(ab.length), rem = Int32List(m.length);
      natMul(ab, a, b);
      natDivMod(quo, rem, ab, m);
      final r = natEquals(rem, small(1, m.length));
      natWipe([ab, quo, rem]);
      return r;
    }

    // λ(n) = (p − 1)(q − 1) / gcd(p − 1, q − 1), in containers of 2·lh
    final phi = Int32List(2 * lh), lam = Int32List(2 * lh), r = Int32List(lh);
    natMul(phi, p1, q1);
    final g = natGcd(p1, q1);
    natDivMod(lam, r, phi, g);
    final dl = natResize(dd, 2 * lh);
    final okD =
        natLess(small(1, l), dd) &
        natLess(dd, nn) &
        natEquals(natResize(dl, l), dd) &
        productIsOne(eh, dl, lam);
    final okCrt =
        natLess(dP, p1) &
        natLess(dQ, q1) &
        productIsOne(eh, dP, p1) &
        productIsOne(eh, dQ, q1);
    final okQinv =
        (1 - natIsZero(qi)) & natLess(qi, pp) & productIsOne(qi, qq, pp);
    natWipe([pp, qq, dd, dP, dQ, qi, p1, q1, pq, phi, lam, r, g, dl, eh, ee]);
    if (okN != 1) return 1;
    if (okDistinct != 1) return 2;
    if (okD != 1) return 3;
    if (okCrt != 1) return 4;
    if (okQinv != 1) return 5;
    return 0;
  }

  /// The key with d from λ(n) and the CRT values computed from p, q, e,
  /// in constant time on fixed-length numbers (e is public; it must be odd
  /// and coprime to p − 1 and q − 1).
  factory RsaPrivateKey.fromPrimes(BigInt p, BigInt q, BigInt e) {
    if (e.isEven || e < BigInt.from(3)) {
      throw const RsaException('RSA public exponent out of range');
    }
    if (p.isNegative || q.isNegative) {
      throw const RsaException('RSA key: n is not p·q');
    }
    final lp = (p.bitLength + 7) >> 3, lq = (q.bitLength + 7) >> 3;
    final len = lp > lq ? lp : lq;
    final pB = bigIntToBytes(p, len), qB = bigIntToBytes(q, len);
    final parts = _keyParts(pB, qB, e);
    zeroize(pB);
    zeroize(qB);
    if (parts == null) {
      throw const RsaException('RSA key: e is not invertible modulo λ(n)');
    }
    return RsaPrivateKey(
      n: bigIntFromBytes(parts.n),
      e: e,
      d: bigIntFromBytes(parts.d),
      p: p,
      q: q,
      dp: bigIntFromBytes(parts.dp),
      dq: bigIntFromBytes(parts.dq),
      qinv: bigIntFromBytes(parts.qinv),
    );
  }

  late final RsaPublicKey publicKey = RsaPublicKey(n, e);

  int get bits => n.bitLength;
  int get length => publicKey.length;

  // The secret parts as fixed-length big-endian bytes, made once at the
  // boundary; every operation works on these, never on the BigInts.
  late final int _lp = (p.bitLength + 7) >> 3, _lq = (q.bitLength + 7) >> 3;
  late final Uint8List _pB = bigIntToBytes(p, _lp), _qB = bigIntToBytes(q, _lq);
  late final Uint8List _dpB = bigIntToBytes(dp, _lp);
  late final Uint8List _dqB = bigIntToBytes(dq, _lq);
  late final Uint8List _qinvB = bigIntToBytes(qinv, _lp);
  late final Uint8List _p1B = _minusOne(_pB), _q1B = _minusOne(_qB);
  late final CtModField _fp = CtModField.secret(_pB);
  late final CtModField _fq = CtModField.secret(_qB);

  // x − 1 for odd x, as bytes of the same length.
  static Uint8List _minusOne(Uint8List x) =>
      Uint8List.fromList(x)..[x.length - 1] &= 0xfe;

  /// RSADP / RSASP1 (RFC 8017, 5.1.2 and 5.2.1): x^d mod n for x of exactly
  /// [length] bytes with x < n; throws [RsaException] otherwise.
  Uint8List privateOp(List<int> x) {
    final k = length;
    if (x.length != k || bigIntFromBytes(x) >= n) {
      throw const RsaException('RSA input out of range');
    }
    final mp = _half(_fp, _lp, _p1B, x, Uint8List.fromList(_dpB));
    final mq = _half(_fq, _lq, _q1B, x, Uint8List.fromList(_dqB));
    // h = qinv·(mp − mq) mod p, m = mq + q·h (RFC 8017, 5.1.2 2.b).
    final fp = _fp;
    final mqp = fp.fromBytesBE(_fq.toBytesBE(mq, _lq));
    final h = fp.zero();
    fp.sub(h, mp, mqp);
    final qi = fp.fromBytesBE(_qinvB);
    fp.mul(h, h, qi);
    final fn = publicKey._fn;
    final m = fn.fromBytesBE(_fq.toBytesBE(mq, _lq));
    final t = fn.fromBytesBE(fp.toBytesBE(h, _lp));
    final qn = fn.fromBytesBE(_qB);
    fn.mul(t, t, qn);
    fn.add(m, m, t);
    // Check with the public exponent before releasing anything.
    final back = fn.zero();
    fn.pow(back, m, e);
    final ok = fn.equals(back, fn.fromBytesBE(x));
    final out = fn.toBytesBE(m, k);
    for (final a in [mp, mq, mqp, h, qi, m, t, back]) {
      a.fillRange(0, a.length, 0);
    }
    if (ok != 1) {
      zeroize(out);
      throw StateError('RSA private operation failed its check');
    }
    return out;
  }

  // x^dP mod P, blinded: ((x·r^e)^(dP + k(P−1)))·r^-1 = x^dP, since
  // e·dP ≡ 1 (mod P − 1).
  Int32List _half(
    CtModField f,
    int len,
    Uint8List primeMinus1,
    List<int> x,
    Uint8List dP,
  ) {
    final xp = f.fromBytesBEWide(x);
    // r: nonzero random element (from len + 8 random bytes, reduced).
    Int32List r;
    do {
      final rb = osRandomBytes(len + 8);
      r = f.fromBytesBEWide(rb);
      zeroize(rb);
    } while (f.isZero(r) == 1);
    final re = f.zero();
    f.pow(re, r, e);
    final blinded = f.zero();
    f.mul(blinded, xp, re);
    final exp = _blindExponent(dP, primeMinus1);
    final y = f.zero();
    f.powSecret(y, blinded, exp);
    final ri = f.zero();
    f.inv(ri, r);
    f.mul(y, y, ri);
    for (final a in [xp, r, re, blinded, ri]) {
      a.fillRange(0, a.length, 0);
    }
    zeroize(exp);
    zeroize(dP);
    return y;
  }

  // dP + k·(P − 1), k a fresh random 64-bit number, with fixed loops:
  // len + 9 bytes, big-endian.
  static Uint8List _blindExponent(Uint8List dP, Uint8List pMinus1) {
    final len = pMinus1.length;
    final k = osRandomBytes(8);
    final outLen = len + 9;
    final out = Uint8List(outLen);
    for (var i = 7; i >= 0; i--) {
      var carry = 0;
      for (var j = len - 1; j >= 0; j--) {
        final pos = outLen - 1 - (7 - i) - (len - 1 - j);
        final v = out[pos] + k[i] * pMinus1[j] + carry;
        out[pos] = v & 0xff;
        carry = v >> 8;
      }
      for (var pos = outLen - 1 - (7 - i) - len; pos >= 0; pos--) {
        final v = out[pos] + carry;
        out[pos] = v & 0xff;
        carry = v >> 8;
      }
    }
    var carry = 0;
    for (var j = len - 1; j >= 0; j--) {
      final pos = outLen - len + j;
      final v = out[pos] + dP[j] + carry;
      out[pos] = v & 0xff;
      carry = v >> 8;
    }
    for (var pos = outLen - len - 1; pos >= 0; pos--) {
      final v = out[pos] + carry;
      out[pos] = v & 0xff;
      carry = v >> 8;
    }
    zeroize(k);
    return out;
  }
}

// ------------------------------------------------------------ key parts

// n, d, dp, dq, qinv of a key as big-endian bytes (n: 2·len, the others
// len or 2·len), computed from p and q of len bytes and a public odd e.
typedef _Parts = ({
  Uint8List n,
  Uint8List d,
  Uint8List dp,
  Uint8List dq,
  Uint8List qinv,
});

// The key values from the primes, in constant time on fixed-length numbers
// (ct_nat.dart): λ(n) by a fixed-step gcd and division, the inverses of the
// public e modulo p − 1, q − 1 and λ(n) by d = (1 + k·m) / e with
// k = −m^-1 mod e, and q^-1 mod p by a fixed-step binary inversion. Null
// when e is not invertible (gcd(e, p − 1) or gcd(e, q − 1) is not 1), which
// is all that a failure reveals.
_Parts? _keyParts(Uint8List pB, Uint8List qB, BigInt e) {
  final len = pB.length;
  final l = natLimbs(len);
  final pp = natFromBytesBE(pB, l), qq = natFromBytesBE(qB, l);
  final one = Int32List(l)..[0] = 1;
  final p1 = Int32List(l), q1 = Int32List(l);
  natSub(p1, pp, one);
  natSub(q1, qq, one);
  final eLen = (e.bitLength + 7) >> 3;
  final ee = natFromBytesBE(bigIntToBytes(e, eLen), natLimbs(eLen));
  final (dp, okP) = _inverseOfPublic(ee, p1);
  final (dq, okQ) = _inverseOfPublic(ee, q1);
  // λ = (p − 1)(q − 1) / gcd(p − 1, q − 1)
  final phi = Int32List(2 * l), lam = Int32List(2 * l), r = Int32List(l);
  natMul(phi, p1, q1);
  final g = natGcd(p1, q1);
  natDivMod(lam, r, phi, g);
  final (d, okD) = _inverseOfPublic(ee, lam);
  // qinv = q^-1 mod p
  final qq2 = natResize(qq, 2 * l),
      quo = Int32List(2 * l),
      qModP = Int32List(l);
  natDivMod(quo, qModP, qq2, pp);
  final (qinv, okI) = natModInverse(qModP, pp);
  final nn = Int32List(2 * l);
  natMul(nn, pp, qq);
  final ok = okP & okQ & okD & okI;
  final out = (
    n: natToBytesBE(nn, 2 * len),
    d: natToBytesBE(d, 2 * len),
    dp: natToBytesBE(dp, len),
    dq: natToBytesBE(dq, len),
    qinv: natToBytesBE(qinv, len),
  );
  natWipe([pp, qq, p1, q1, phi, lam, r, g, d, dp, dq, qq2, quo, qModP, qinv]);
  if (ok != 1) {
    for (final b in [out.d, out.dp, out.dq, out.qinv]) {
      zeroize(b);
    }
    return null;
  }
  return out;
}

// e^-1 mod m for a public odd e and a secret m (m > e is not required):
// with r = m mod e and k = −r^-1 mod e, e·d = 1 + k·m, so
// d = (1 + k·m) / e is an exact division and d < m. Constant time for the
// lengths; returns 0 as the flag when gcd(e, m) != 1.
(Int32List, int) _inverseOfPublic(Int32List e, Int32List m) {
  final le = e.length, lm = m.length;
  final quo = Int32List(lm), r = Int32List(le);
  natDivMod(quo, r, m, e);
  final (ri, ok) = natModInverse(r, e);
  final k = Int32List(le);
  natSub(k, e, ri); // in 1 .. e − 1 when ok
  final km = Int32List(le + lm);
  natMul(km, k, m);
  final oneW = Int32List(le + lm)..[0] = 1;
  natAdd(km, km, oneW);
  final d = Int32List(le + lm), rem = Int32List(le);
  natDivMod(d, rem, km, e);
  final out = natResize(d, lm);
  natWipe([quo, r, ri, k, km, d, rem]);
  return (out, ok);
}

// ------------------------------------------------------------ generation

/// A new RSA key of [bits] (2048, 3072 or 4096) with e = 65537, by
/// FIPS 186-5, A.1.3.
RsaPrivateKey generateRsaKey(int bits, {RandomBytes? random}) {
  if (bits != 2048 && bits != 3072 && bits != 4096) {
    throw ArgumentError('RSA key size must be 2048, 3072 or 4096 bits');
  }
  final rnd = random ?? OsRandom.instance;
  final e = BigInt.from(65537);
  final half = bits ~/ 2;
  // Table B.1: 1024-bit primes 5 rounds (2^-112), 1536-bit 4 (2^-128),
  // 2048-bit 4 (2^-144).
  final rounds = half == 1024 ? 5 : 4;
  final bound = _boundBytes(half);
  final pB = _prime(half, e, rnd, rounds, null, bound);
  final qB = _prime(half, e, rnd, rounds, pB, bound);
  final parts = _keyParts(pB, qB, e);
  if (parts == null) {
    // gcd(p − 1, e) = 1 was checked for each prime; not reached.
    throw StateError('RSA key generation failed');
  }
  // FIPS 186-5, A.1.1: d > 2^(nlen/2); practically never fails. The
  // comparison is on fixed-length bytes; a refusal starts over.
  final dNat = natFromBytesBE(parts.d, natLimbs(parts.d.length));
  final limit = natFromBytesBE(
    bigIntToBytes(BigInt.one << half, parts.d.length),
    natLimbs(parts.d.length),
  );
  final dBig = natLess(limit, dNat);
  natWipe([dNat]);
  if (dBig != 1) {
    for (final b in [pB, qB, parts.d, parts.dp, parts.dq, parts.qinv]) {
      zeroize(b);
    }
    return generateRsaKey(bits, random: random);
  }
  final key = RsaPrivateKey(
    n: bigIntFromBytes(parts.n),
    e: e,
    d: bigIntFromBytes(parts.d),
    p: bigIntFromBytes(pB),
    q: bigIntFromBytes(qB),
    dp: bigIntFromBytes(parts.dp),
    dq: bigIntFromBytes(parts.dq),
    qinv: bigIntFromBytes(parts.qinv),
  );
  for (final b in [pB, qB, parts.d, parts.dp, parts.dq, parts.qinv]) {
    zeroize(b);
  }
  return key;
}

// sqrt(2)·2^(half−1) as an integer bound (floor), computed exactly. Public.
BigInt _lowerBound(int half) {
  // floor(sqrt(2^(2·half − 1)))
  final target = BigInt.one << (2 * half - 1);
  var x = BigInt.one << (half - 1);
  var step = BigInt.one << (half - 2);
  while (step > BigInt.zero) {
    final y = x + step;
    if (y * y <= target) x = y;
    step >>= 1;
  }
  return x;
}

Uint8List _boundBytes(int half) => bigIntToBytes(_lowerBound(half), half ~/ 8);

final List<int> _smallPrimes = () {
  final sieve = List<bool>.filled(2048, true);
  final out = <int>[];
  for (var i = 3; i < 2048; i += 2) {
    if (!sieve[i]) continue;
    out.add(i);
    for (var j = i * i; j < 2048; j += 2 * i) {
      sieve[j] = false;
    }
  }
  return out;
}();

// The small primes in groups whose product is below 2^22, so that one
// pass over the candidate gives its remainder modulo the whole group.
final List<(int, List<int>)> _primeGroups = () {
  final out = <(int, List<int>)>[];
  var prod = 1, group = <int>[];
  for (final s in _smallPrimes) {
    if (prod * s >= 1 << 22) {
      out.add((prod, group));
      prod = 1;
      group = <int>[];
    }
    prod *= s;
    group.add(s);
  }
  out.add((prod, group));
  return out;
}();

Uint8List _prime(
  int half,
  BigInt e,
  RandomBytes rnd,
  int rounds,
  Uint8List? p,
  Uint8List bound,
) {
  final bytes = half ~/ 8;
  final limit = 5 * 2 * half * (p == null ? 1 : 2);
  for (var i = 0; i < limit; i++) {
    final b = rnd.nextBytes(bytes);
    b[0] |= 0xc0; // the two most significant bits (A.1.3 4.2.1)
    b[bytes - 1] |= 1;
    if (_candidate(b, half, e, p, bound, rounds, rnd)) return b;
    zeroize(b);
  }
  throw StateError('RSA prime generation failed');
}

// A.1.3 steps 4.4–4.6 (p) and 5.4–5.7 (q, with [p] given): the bound
// √2·2^(half−1), the distance from p, gcd(c − 1, e) = 1, then trial
// division and Miller–Rabin. Every check runs in constant time on the
// fixed-length candidate; a refusal discards it.
bool _candidate(
  Uint8List c,
  int half,
  BigInt e,
  Uint8List? p,
  Uint8List bound,
  int rounds,
  RandomBytes rnd,
) {
  final len = c.length;
  final l = natLimbs(len);
  final cc = natFromBytesBE(c, l);
  try {
    if ((cc[0] & 1) == 0) return false;
    if (natLess(cc, natFromBytesBE(bound, l)) == 1) return false;
    if (p != null) {
      // |c − p| > 2^(half − 100)
      final pp = natFromBytesBE(p, l);
      final d1 = Int32List(l), d2 = Int32List(l);
      final neg = natSub(d1, cc, pp);
      natSub(d2, pp, cc);
      natSelect(d1, d2, d1, neg);
      final lim = natFromBytesBE(
        bigIntToBytes((BigInt.one << (half - 100)) + BigInt.one, len),
        l,
      );
      final far = 1 - natLess(d1, lim);
      natWipe([pp, d1, d2]);
      if (far != 1) return false;
    }
    if (!_trialDivision(cc)) return false;
    // gcd(c − 1, e) = 1
    final c1 = Int32List.fromList(cc)..[0] &= _mask24 - 1;
    int coprime;
    if (e == BigInt.from(65537)) {
      coprime = 1 - _isZeroSmall(natModSmall(c1, 65537)); // e is prime
    } else {
      final eLen = (e.bitLength + 7) >> 3;
      final el = l > natLimbs(eLen) ? l : natLimbs(eLen);
      final ee = natFromBytesBE(bigIntToBytes(e, eLen), el);
      final g = natGcd(natResize(c1, el), ee);
      coprime = natEquals(g, Int32List(el)..[0] = 1);
    }
    natWipe([c1]);
    if (coprime != 1) return false;
    return _millerRabin(c, rounds, rnd);
  } finally {
    natWipe([cc]);
  }
}

const int _mask24 = 0xffffff;

// 1 if the small value v is zero, else 0 (v below 2^31).
int _isZeroSmall(int v) => ctIsNegative(v - 1);

/// For tests only (NIST CAVP KAT of A.1.3 prime candidates): whether the
/// key generator accepts [c] as a prime of [half] bits for exponent [e],
/// as p, or as q when [p] is given. Not a primality test for other uses.
bool rsaPrimeCandidateForTest(BigInt c, int half, BigInt e, [BigInt? p]) {
  if (c.isNegative || c.bitLength > half) return false;
  final len = half ~/ 8;
  return _candidate(
    bigIntToBytes(c, len),
    half,
    e,
    p == null ? null : bigIntToBytes(p, len),
    _boundBytes(half),
    half == 1024 ? 5 : 4,
    OsRandom.instance,
  );
}

// No small prime divides c: every remainder is computed (one pass over c
// per group of primes, then each prime from the group's remainder).
bool _trialDivision(Int32List c) {
  var bad = 0;
  for (final (prod, primes) in _primeGroups) {
    final r = natModSmall(c, prod);
    for (final s in primes) {
      bad |= _isZeroSmall(natSmallMod(r, s));
    }
  }
  return bad == 0;
}

// The squarings after b^m are done up to this count for every candidate,
// whatever its a (2^a ‖ w − 1). A candidate with a above it is refused: one
// in 2^64, with no measurable effect on the distribution of primes.
const int _maxA = 64;

// FIPS 186-5, B.3.1, in constant time for the accepted candidate: the
// field of the secret w set up without BigInt, b^m by the constant-time
// exponentiation, then always _maxA − 1 squarings with the result taken by
// arithmetic, so neither a nor the point where −1 appears changes the
// steps. A round that proves w composite ends the test (w is discarded).
bool _millerRabin(Uint8List wB, int iterations, RandomBytes rnd) {
  final len = wB.length;
  final l = natLimbs(len);
  final w1 = natFromBytesBE(wB, l)..[0] &= _mask24 - 1; // w − 1 (w odd)
  final a = natTrailingZeros(w1, _maxA + 1);
  if (a > _maxA) {
    natWipe([w1]);
    return false;
  }
  final m = Int32List.fromList(w1);
  natShrSecret(m, a, _maxA);
  final mBytes = natToBytesBE(m, len);
  final f = CtModField.secret(wB);
  final one = f.one();
  final minus1 = f.zero();
  f.neg(minus1, one);
  final two = Int32List(l)..[0] = 2;
  try {
    for (var i = 0; i < iterations; i++) {
      // b in [2, w − 2], by rejection (a refused b is discarded)
      Uint8List rb;
      while (true) {
        rb = rnd.nextBytes(len);
        final b = natFromBytesBE(rb, l);
        final ok = (1 - natLess(b, two)) & natLess(b, w1);
        natWipe([b]);
        if (ok == 1) break;
        zeroize(rb);
      }
      final z = f.zero();
      f.powSecret(z, f.fromBytesBE(rb), mBytes);
      zeroize(rb);
      var pass = f.equals(z, one) | f.equals(z, minus1);
      for (var j = 1; j < _maxA; j++) {
        f.sqr(z, z);
        pass |= f.equals(z, minus1) & ctIsNegative(j - a);
      }
      z.fillRange(0, z.length, 0);
      if (pass != 1) return false;
    }
    return true;
  } finally {
    zeroize(mBytes);
    natWipe([w1, m, one, minus1]);
  }
}
