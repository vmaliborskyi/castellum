// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// ECDSA (FIPS 186-5, 6.4) on P-256, P-384 and P-521, written by us.
///
/// Nonces are derived as in RFC 6979 (HMAC_DRBG over the private key and
/// the message hash, with the signature's hash) and, by default, hedged:
/// fresh random bytes go in as the additional data k' of RFC 6979, 3.6, so
/// a weak generator alone cannot reveal the key and a fault on a repeated
/// message does not give two signatures with one nonce. With
/// `deterministic: true` the nonce is exactly RFC 6979's (for its test
/// vectors and for protocols that need it).
///
/// Signatures are r || s, each [EcCurve.scalarLength] bytes (IEEE P1363);
/// [ecdsaToDer] and [ecdsaFromDer] convert to and from the strict DER
/// form. s is not normalised: (r, s) and (r, n − s) both verify, as
/// FIPS 186-5 defines it, so a signature is not an identifier.
library;

import 'dart:typed_data';

import '../foundation/big_int.dart';
import '../foundation/bytes.dart';
import '../foundation/os_random.dart';
import '../hash/hash.dart';
import '../hash/mac.dart';
import '../keys/der.dart';
import 'curve.dart';

/// ECDSA with one curve and one hash.
final class Ecdsa {
  final EcCurve curve;
  final Hash hash;
  const Ecdsa(this.curve, this.hash);

  int get signatureLength => 2 * curve.scalarLength;

  /// Signs [message] (hashed here) with the private scalar [d].
  Uint8List sign(
    List<int> d,
    List<int> message, {
    RandomBytes? random,
    bool deterministic = false,
  }) => signDigest(
    d,
    hash.digest(message),
    random: random,
    deterministic: deterministic,
  );

  /// Signs a digest computed by the caller with [hash].
  Uint8List signDigest(
    List<int> d,
    List<int> digest, {
    RandomBytes? random,
    bool deterministic = false,
  }) {
    final c = curve, sf = c.scalars;
    final x = c.checkPrivateKey(d);
    final h1 = Uint8List.fromList(digest);
    final extra = deterministic
        ? Uint8List(0)
        : (random ?? OsRandom.instance).nextBytes(32);
    final drbg = _Rfc6979(this, x, h1, extra);
    final e = sf.fromBytesBE(_bits2octets(h1)); // e mod n, public
    final xd = sf.fromBytesBE(x);
    try {
      while (true) {
        final k = drbg.next();
        final sig = _signWith(xd, e, k);
        zeroize(k);
        // r = 0 or s = 0: probability ~2^-256; take the next nonce.
        if (sig != null) return sig;
      }
    } finally {
      zeroize(x);
      xd.fillRange(0, xd.length, 0);
      drbg.wipe();
    }
  }

  /// FIPS 186-5, 6.4.1 steps 4 to 9 with a given nonce [k]; null if r or s
  /// is 0. Constant time in k and d.
  Uint8List? _signWith(Int32List xd, Int32List e, Uint8List k) {
    final c = curve, sf = c.scalars;
    final rx = c.mulBaseX(k); // field element
    final r = sf.fromBytesBE(c.field.toBytesBE(rx, c.fieldLength)); // x mod n
    rx.fillRange(0, rx.length, 0);
    // s = k^-1 (e + r d) mod n.
    final kk = sf.fromBytesBE(k);
    final kinv = sf.zero();
    sf.inv(kinv, kk);
    final t = sf.zero();
    sf.mul(t, xd, r);
    sf.add(t, t, e);
    sf.mul(t, t, kinv);
    kk.fillRange(0, kk.length, 0);
    kinv.fillRange(0, kinv.length, 0);
    if (sf.isZero(r) == 1 || sf.isZero(t) == 1) return null;
    final out = Uint8List(signatureLength)
      ..setRange(0, c.scalarLength, sf.toBytesBE(r, c.scalarLength))
      ..setRange(
        c.scalarLength,
        signatureLength,
        sf.toBytesBE(t, c.scalarLength),
      );
    t.fillRange(0, t.length, 0);
    return out;
  }

  /// Known-answer tests only (NIST CAVP SigGen gives d and k): the
  /// signature of [digest] with the nonce [k] (1 <= k < n). Never use a
  /// chosen nonce otherwise: a repeated or guessable k reveals the key.
  Uint8List signDigestWithNonceForTest(
    List<int> d,
    List<int> digest,
    List<int> k,
  ) {
    final sf = curve.scalars;
    final x = curve.checkPrivateKey(d);
    final kk = curve.checkPrivateKey(k);
    final e = sf.fromBytesBE(_bits2octets(Uint8List.fromList(digest)));
    final xd = sf.fromBytesBE(x);
    final sig = _signWith(xd, e, kk);
    zeroize(x);
    zeroize(kk);
    xd.fillRange(0, xd.length, 0);
    if (sig == null) throw const EcException('r or s is 0 for this nonce');
    return sig;
  }

  /// Verifies an r || s [signature] of [message] for the SEC 1 point [q].
  bool verify(List<int> q, List<int> message, List<int> signature) =>
      verifyDigest(q, hash.digest(message), signature);

  /// Verifies a signature of a digest computed with [hash].
  bool verifyDigest(List<int> q, List<int> digest, List<int> signature) {
    final c = curve;
    if (signature.length != signatureLength) return false;
    final r = bigIntFromBytes(signature.sublist(0, c.scalarLength));
    final s = bigIntFromBytes(signature.sublist(c.scalarLength));
    if (r == BigInt.zero || s == BigInt.zero || r >= c.n || s >= c.n) {
      return false;
    }
    final Uint8List point;
    try {
      point = c.validatePoint(q);
    } on EcException {
      return false;
    }
    final e = bigIntFromBytes(_bits2octets(Uint8List.fromList(digest)));
    final w = s.modInverse(c.n);
    final u1 = e * w % c.n, u2 = r * w % c.n;
    final pt = c.mulAddPublic(u1, u2, point);
    if (pt == null) return false;
    return pt.$1 % c.n == r;
  }

  // bits2int (RFC 6979, 2.3.2), then mod n, as scalarLength bytes.
  Uint8List _bits2octets(Uint8List h) {
    final c = curve;
    final qlen = c.n.bitLength;
    var v = bigIntFromBytes(h);
    final hlen = 8 * h.length;
    if (hlen > qlen) v = v >> (hlen - qlen);
    return bigIntToBytes(v % c.n, c.scalarLength);
  }
}

// RFC 6979, 3.2 (steps b to h), with the additional data k' of 3.6.
final class _Rfc6979 {
  final Ecdsa _e;
  Uint8List _k, _v;
  bool _first = true;

  _Rfc6979(this._e, Uint8List x, Uint8List h1, Uint8List extra)
    : _k = Uint8List(_e.hash.outputLength),
      _v = Uint8List(_e.hash.outputLength)
        ..fillRange(0, _e.hash.outputLength, 1) {
    final h = _e._bits2octets(h1);
    _k = _nextK([
      _v,
      [0],
      x,
      h,
      extra,
    ]);
    _v = _nextV();
    _k = _nextK([
      _v,
      [1],
      x,
      h,
      extra,
    ]);
    _v = _nextV();
    zeroize(h);
  }

  // The new K = HMAC_K(parts) or V = HMAC_K(V); the old value is wiped.
  Uint8List _nextK(List<List<int>> parts) {
    final k = _mac(_k, parts);
    zeroize(_k);
    return k;
  }

  Uint8List _nextV() {
    final v = _mac(_k, [_v]);
    zeroize(_v);
    return v;
  }

  Uint8List _mac(Uint8List key, List<List<int>> parts) {
    final s = Hmac(_e.hash, key).start();
    for (final p in parts) {
      s.add(p);
    }
    return s.close();
  }

  /// The next candidate k in [1, n − 1], scalarLength bytes.
  Uint8List next() {
    final c = _e.curve;
    final qlen = c.n.bitLength;
    while (true) {
      if (!_first) {
        _k = _nextK([
          _v,
          [0],
        ]);
        _v = _nextV();
      }
      _first = false;
      final t = <int>[];
      while (8 * t.length < qlen) {
        _v = _nextV();
        t.addAll(_v);
      }
      // bits2int(T): the leftmost qlen bits.
      final tb = Uint8List.fromList(t);
      final k = _leftBits(tb, qlen, c.scalarLength);
      zeroize(tb);
      t.fillRange(0, t.length, 0);
      if (_inRange(k, c)) return k;
      zeroize(k);
    }
  }

  // The leftmost [bits] bits of [t] as a [len]-byte big-endian number.
  static Uint8List _leftBits(Uint8List t, int bits, int len) {
    final shift = 8 * t.length - bits; // >= 0
    final out = Uint8List(len);
    // value = t >> shift; computed bytewise with fixed loops.
    final whole = shift >> 3, part = shift & 7;
    for (var i = 0; i < len; i++) {
      final src = t.length - whole - len + i; // byte that ends at i
      final lo = src >= 0 && src < t.length ? t[src] : 0;
      final hi = src - 1 >= 0 && src - 1 < t.length ? t[src - 1] : 0;
      out[i] = ((lo >> part) | (hi << (8 - part))) & 0xff;
    }
    return out;
  }

  // 1 <= k < n without branching on k.
  static bool _inRange(Uint8List k, EcCurve c) {
    var acc = 0;
    for (final v in k) {
      acc |= v;
    }
    var borrow = 0;
    final nb = bigIntToBytes(c.n, c.scalarLength);
    for (var i = k.length - 1; i >= 0; i--) {
      borrow = ctIsNegative(k[i] - nb[i] - borrow);
    }
    return (ctEqualInt(acc, 0) ^ 1) & borrow == 1;
  }

  void wipe() {
    zeroize(_k);
    zeroize(_v);
  }
}

/// r || s as DER: SEQUENCE { INTEGER r, INTEGER s }.
Uint8List ecdsaToDer(List<int> p1363) {
  final half = p1363.length ~/ 2;
  return Der.sequence([
    Der.integer(bigIntFromBytes(p1363.sublist(0, half))),
    Der.integer(bigIntFromBytes(p1363.sublist(half))),
  ]);
}

/// Strict DER (minimal lengths and integers, positive, nothing after) to
/// r || s of [scalarLength]-byte halves; null if malformed or out of
/// range for the length.
Uint8List? ecdsaFromDer(List<int> der, int scalarLength) {
  try {
    final rd = DerReader(Uint8List.fromList(der));
    final seq = rd.sequence();
    rd.expectEnd();
    final r = seq.integer(), s = seq.integer();
    seq.expectEnd();
    final limit = BigInt.one << (8 * scalarLength);
    if (r.isNegative || s.isNegative || r >= limit || s >= limit) return null;
    final out = Uint8List(2 * scalarLength)
      ..setRange(0, scalarLength, bigIntToBytes(r, scalarLength))
      ..setRange(
        scalarLength,
        2 * scalarLength,
        bigIntToBytes(s, scalarLength),
      );
    // Re-encoding must give the same bytes (rejects any non-minimal form
    // the reader let through).
    final again = ecdsaToDer(out);
    if (!ctEquals(again, der)) return null;
    return out;
  } on KeyEncodingException {
    return null;
  }
}
