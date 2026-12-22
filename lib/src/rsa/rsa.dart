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
///
/// BigInt is used only for public values and at the boundary (keys come in
/// and go out as integers); it is not constant time.
library;

import 'dart:typed_data';

import '../foundation/big_int.dart';
import '../foundation/bytes.dart';
import '../foundation/os_random.dart';
import '../keys/key_types.dart';
import '../math/ct_mod.dart';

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
    final one = BigInt.one;
    if (p <= one || q <= one || p.isEven || q.isEven || p * q != n) {
      throw const RsaException('RSA key: n is not p·q');
    }
    if (p == q) throw const RsaException('RSA key: p = q');
    publicKey; // checks n and e
    final p1 = p - one, q1 = q - one;
    final lambda = p1 * q1 ~/ p1.gcd(q1);
    if (d <= one || d >= n || (e * d) % lambda != one) {
      throw const RsaException('RSA key: e·d is not 1 modulo λ(n)');
    }
    if (dp != d % p1 || dq != d % q1) {
      throw const RsaException('RSA key: wrong CRT exponents');
    }
    if (qinv <= BigInt.zero || qinv >= p || (qinv * q) % p != one) {
      throw const RsaException('RSA key: wrong CRT coefficient');
    }
  }

  /// The key with d from λ(n) and the CRT values computed from p, q, e.
  factory RsaPrivateKey.fromPrimes(BigInt p, BigInt q, BigInt e) {
    final one = BigInt.one;
    final p1 = p - one, q1 = q - one;
    final lambda = p1 * q1 ~/ p1.gcd(q1);
    final d = e.modInverse(lambda);
    return RsaPrivateKey(
      n: p * q,
      e: e,
      d: d,
      p: p,
      q: q,
      dp: d % p1,
      dq: d % q1,
      qinv: q.modInverse(p),
    );
  }

  late final RsaPublicKey publicKey = RsaPublicKey(n, e);

  int get bits => n.bitLength;
  int get length => publicKey.length;

  late final CtModField _fp = CtModField(p), _fq = CtModField(q);
  late final int _lp = (p.bitLength + 7) >> 3, _lq = (q.bitLength + 7) >> 3;

  /// RSADP / RSASP1 (RFC 8017, 5.1.2 and 5.2.1): x^d mod n for x of exactly
  /// [length] bytes with x < n; throws [RsaException] otherwise.
  Uint8List privateOp(List<int> x) {
    final k = length;
    if (x.length != k || bigIntFromBytes(x) >= n) {
      throw const RsaException('RSA input out of range');
    }
    final mp = _half(_fp, _lp, p, x, bigIntToBytes(dp, _lp));
    final mq = _half(_fq, _lq, q, x, bigIntToBytes(dq, _lq));
    // h = qinv·(mp − mq) mod p, m = mq + q·h (RFC 8017, 5.1.2 2.b).
    final fp = _fp;
    final mqp = fp.fromBytesBE(_fq.toBytesBE(mq, _lq));
    final h = fp.zero();
    fp.sub(h, mp, mqp);
    final qi = fp.fromBytesBE(bigIntToBytes(qinv, _lp));
    fp.mul(h, h, qi);
    final fn = publicKey._fn;
    final m = fn.fromBytesBE(_fq.toBytesBE(mq, _lq));
    final t = fn.fromBytesBE(fp.toBytesBE(h, _lp));
    final qn = fn.fromBigInt(q);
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
    BigInt prime,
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
    final exp = _blindExponent(dP, bigIntToBytes(prime - BigInt.one, len));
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
  final p = _prime(half, e, rnd, rounds, null);
  final q = _prime(half, e, rnd, rounds, p);
  final key = RsaPrivateKey.fromPrimes(p, q, e);
  if (key.d.bitLength <= half) {
    // FIPS 186-5, A.1.1: d > 2^(nlen/2); practically never happens.
    return generateRsaKey(bits, random: random);
  }
  return key;
}

// sqrt(2)·2^(half−1) as an integer bound (floor), computed exactly.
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

BigInt _prime(int half, BigInt e, RandomBytes rnd, int rounds, BigInt? p) {
  final bound = _lowerBound(half);
  final bytes = half ~/ 8;
  final limit = 5 * 2 * half * (p == null ? 1 : 2);
  for (var i = 0; i < limit; i++) {
    final b = rnd.nextBytes(bytes);
    b[0] |= 0xc0; // the two most significant bits (A.1.3 4.2.1)
    b[bytes - 1] |= 1;
    final c = bigIntFromBytes(b);
    zeroize(b);
    if (_candidate(c, half, e, p, bound, rounds, rnd)) return c;
  }
  throw StateError('RSA prime generation failed');
}

// A.1.3 steps 4.4–4.6 (p) and 5.4–5.7 (q, with [p] given): the bound
// √2·2^(half−1), the distance from p, gcd(c − 1, e) = 1, then trial
// division and Miller–Rabin.
bool _candidate(
  BigInt c,
  int half,
  BigInt e,
  BigInt? p,
  BigInt bound,
  int rounds,
  RandomBytes rnd,
) {
  if (c.isEven || c.bitLength > half || c < bound) return false;
  if (p != null && (c - p).abs() <= BigInt.one << (half - 100)) return false;
  if ((c - BigInt.one).gcd(e) != BigInt.one) return false;
  if (!_trialDivision(c)) return false;
  return _millerRabin(c, rounds, rnd);
}

/// For tests only (NIST CAVP KAT of A.1.3 prime candidates): whether the
/// key generator accepts [c] as a prime of [half] bits for exponent [e],
/// as p, or as q when [p] is given. Not a primality test for other uses.
bool rsaPrimeCandidateForTest(BigInt c, int half, BigInt e, [BigInt? p]) =>
    _candidate(
      c,
      half,
      e,
      p,
      _lowerBound(half),
      half == 1024 ? 5 : 4,
      OsRandom.instance,
    );

bool _trialDivision(BigInt c) {
  for (final s in _smallPrimes) {
    if ((c % BigInt.from(s)) == BigInt.zero) return false;
  }
  return true;
}

// FIPS 186-5, B.3.1, with the exponentiation in constant time.
bool _millerRabin(BigInt w, int iterations, RandomBytes rnd) {
  final w1 = w - BigInt.one;
  var a = 0;
  var m = w1;
  while (m.isEven) {
    m >>= 1;
    a++;
  }
  final f = CtModField(w);
  final len = (w.bitLength + 7) >> 3;
  final mBytes = bigIntToBytes(m, len);
  final one = f.one();
  final minus1 = f.zero();
  f.neg(minus1, one);
  for (var i = 0; i < iterations; i++) {
    BigInt b;
    do {
      final rb = rnd.nextBytes(len);
      final extra = 8 * len - w.bitLength;
      rb[0] &= 0xff >> extra;
      b = bigIntFromBytes(rb);
    } while (b <= BigInt.one || b >= w1);
    final z = f.zero();
    f.powSecret(z, f.fromBigInt(b), mBytes);
    if (f.equals(z, one) == 1 || f.equals(z, minus1) == 1) continue;
    var composite = true;
    for (var j = 1; j < a; j++) {
      f.sqr(z, z);
      if (f.equals(z, minus1) == 1) {
        composite = false;
        break;
      }
      if (f.equals(z, one) == 1) break;
    }
    if (composite) return false;
  }
  zeroize(mBytes);
  return true;
}
