// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// ML-DSA (FIPS 204): ML-DSA-44, ML-DSA-65 and ML-DSA-87, pure and with
/// pre-hashing (HashML-DSA), hedged (default) or deterministic signing,
/// and signing of an externally computed μ.
///
/// Constant time with respect to secret data on the VM, under dart2js and
/// under dart2wasm: reduction modulo q uses an exact floating-point
/// quotient estimate corrected with masks (products are below 2^46, exact
/// in doubles), Decompose uses the multiplication formulas of the
/// reference implementation (no division by 2·γ2), norms and hints are
/// computed without secret-dependent branches, and only the final
/// accept/reject decision of each signing attempt is a branch, as FIPS 204
/// allows (rejected attempts are not revealed).
library src.primitives.ml_dsa;

import 'dart:typed_data';

import '../hash/hash.dart';
import '../hash/sha256.dart';
import '../hash/sha3.dart';
import '../hash/sha512.dart';

import '../foundation/os_random.dart';
import '../foundation/bytes.dart';

const int _q = 8380417;
const int _n = 256;
const int _d = 13;
const double _invQ = 1 / _q;

// x - q if x >= q, for x < 2q.
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int _csub(int x) {
  final d = x - _q;
  return d + _q * ctIsNegative(d);
}

// x mod q for 0 <= x < q^2: floor(x/q) estimated in floating point (exact
// inputs below 2^53), then corrected by at most one step either way.
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int _reduce(int x) {
  var r = x - (x * _invQ).floor() * _q;
  r += _q * ctIsNegative(r);
  return _csub(r);
}

@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int _mul(int a, int b) => _reduce(a * b);
int _add(int a, int b) => _csub(a + b);
int _sub(int a, int b) => _csub(a - b + _q);

// Centered representative in (-(q-1)/2, (q-1)/2].
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int _center(int x) => x - _q * ctIsNegative(_halfQ - x);

// |x| for a centered small value.
int _abs(int x) => x - 2 * x * ctIsNegative(x);

const int _halfQ = (_q - 1) ~/ 2;

const _zetas = <int>[
  1,
  4808194,
  3765607,
  3761513,
  5178923,
  5496691,
  5234739,
  5178987,
  7778734,
  3542485,
  2682288,
  2129892,
  3764867,
  7375178,
  557458,
  7159240,
  5010068,
  4317364,
  2663378,
  6705802,
  4855975,
  7946292,
  676590,
  7044481,
  5152541,
  1714295,
  2453983,
  1460718,
  7737789,
  4795319,
  2815639,
  2283733,
  3602218,
  3182878,
  2740543,
  4793971,
  5269599,
  2101410,
  3704823,
  1159875,
  394148,
  928749,
  1095468,
  4874037,
  2071829,
  4361428,
  3241972,
  2156050,
  3415069,
  1759347,
  7562881,
  4805951,
  3756790,
  6444618,
  6663429,
  4430364,
  5483103,
  3192354,
  556856,
  3870317,
  2917338,
  1853806,
  3345963,
  1858416,
  3073009,
  1277625,
  5744944,
  3852015,
  4183372,
  5157610,
  5258977,
  8106357,
  2508980,
  2028118,
  1937570,
  4564692,
  2811291,
  5396636,
  7270901,
  4158088,
  1528066,
  482649,
  1148858,
  5418153,
  7814814,
  169688,
  2462444,
  5046034,
  4213992,
  4892034,
  1987814,
  5183169,
  1736313,
  235407,
  5130263,
  3258457,
  5801164,
  1787943,
  5989328,
  6125690,
  3482206,
  4197502,
  7080401,
  6018354,
  7062739,
  2461387,
  3035980,
  621164,
  3901472,
  7153756,
  2925816,
  3374250,
  1356448,
  5604662,
  2683270,
  5601629,
  4912752,
  2312838,
  7727142,
  7921254,
  348812,
  8052569,
  1011223,
  6026202,
  4561790,
  6458164,
  6143691,
  1744507,
  1753,
  6444997,
  5720892,
  6924527,
  2660408,
  6600190,
  8321269,
  2772600,
  1182243,
  87208,
  636927,
  4415111,
  4423672,
  6084020,
  5095502,
  4663471,
  8352605,
  822541,
  1009365,
  5926272,
  6400920,
  1596822,
  4423473,
  4620952,
  6695264,
  4969849,
  2678278,
  4611469,
  4829411,
  635956,
  8129971,
  5925040,
  4234153,
  6607829,
  2192938,
  6653329,
  2387513,
  4768667,
  8111961,
  5199961,
  3747250,
  2296099,
  1239911,
  4541938,
  3195676,
  2642980,
  1254190,
  8368000,
  2998219,
  141835,
  8291116,
  2513018,
  7025525,
  613238,
  7070156,
  6161950,
  7921677,
  6458423,
  4040196,
  4908348,
  2039144,
  6500539,
  7561656,
  6201452,
  6757063,
  2105286,
  6006015,
  6346610,
  586241,
  7200804,
  527981,
  5637006,
  6903432,
  1994046,
  2491325,
  6987258,
  507927,
  7192532,
  7655613,
  6545891,
  5346675,
  8041997,
  2647994,
  3009748,
  5767564,
  4148469,
  749577,
  4357667,
  3980599,
  2569011,
  6764887,
  1723229,
  1665318,
  2028038,
  1163598,
  5011144,
  3994671,
  8368538,
  7009900,
  3020393,
  3363542,
  214880,
  545376,
  7609976,
  3105558,
  7277073,
  508145,
  7826699,
  860144,
  3430436,
  140244,
  6866265,
  6195333,
  3123762,
  2358373,
  6187330,
  5365997,
  6663603,
  2926054,
  7987710,
  8077412,
  3531229,
  4405932,
  4606686,
  1900052,
  7598542,
  1054478,
  7648983,
];

typedef _Poly = Int32List;

void _ntt(_Poly w) {
  var m = 0;
  for (var len = 128; len >= 1; len >>= 1) {
    for (var start = 0; start < _n; start += 2 * len) {
      final z = _zetas[++m];
      for (var j = start; j < start + len; j++) {
        final t = _mul(z, w[j + len]);
        w[j + len] = _sub(w[j], t);
        w[j] = _add(w[j], t);
      }
    }
  }
}

void _invNtt(_Poly w) {
  var m = 256;
  for (var len = 1; len < _n; len <<= 1) {
    for (var start = 0; start < _n; start += 2 * len) {
      final z = _q - _zetas[--m];
      for (var j = start; j < start + len; j++) {
        final t = w[j];
        w[j] = _add(t, w[j + len]);
        w[j + len] = _mul(z, _sub(t, w[j + len]));
      }
    }
  }
  for (var j = 0; j < _n; j++) {
    w[j] = _mul(w[j], 8347681);
  }
}

_Poly _pointwise(_Poly a, _Poly b) {
  final r = _Poly(_n);
  for (var j = 0; j < _n; j++) {
    r[j] = _mul(a[j], b[j]);
  }
  return r;
}

void _accPointwise(_Poly acc, _Poly a, _Poly b) {
  for (var j = 0; j < _n; j++) {
    acc[j] = _add(acc[j], _mul(a[j], b[j]));
  }
}

_Poly _copy(_Poly a) => Int32List.fromList(a);

Uint8List _shake(int bits, List<List<int>> parts, int length) {
  final d = (bits == 128 ? Shake.shake128 : Shake.shake256).start();
  for (final p in parts) {
    d.add(p);
  }
  return d.read(length);
}

// Packs values (already shifted to be non-negative) of `bits` bits.
void _pack(List<int> v, int bits, Uint8List out, int off) {
  var acc = 0, n = 0, o = off;
  for (final x in v) {
    acc |= x << n;
    n += bits;
    while (n >= 8) {
      out[o++] = acc & 0xff;
      acc >>= 8;
      n -= 8;
    }
  }
}

List<int> _unpack(Uint8List b, int off, int bits, int count) {
  final out = List<int>.filled(count, 0);
  var acc = 0, n = 0, o = off;
  final mask = (1 << bits) - 1;
  for (var i = 0; i < count; i++) {
    while (n < bits) {
      acc |= b[o++] << n;
      n += 8;
    }
    out[i] = acc & mask;
    acc >>= bits;
    n -= bits;
  }
  return out;
}

int _bitlen(int x) => x == 0 ? 0 : x.bitLength;

/// The input is not a valid ML-DSA key (wrong length or coefficients out
/// of range) or a context is too long.
class MlDsaException implements Exception {
  final String message;
  MlDsaException(this.message);
  @override
  String toString() => 'MlDsaException: $message';
}

/// Pre-hash functions of HashML-DSA (FIPS 204, section 5.4).
enum MlDsaPreHash {
  sha256('0609608648016503040201', 32),
  sha512('0609608648016503040203', 64),
  shake128('060960864801650304020b', 32),
  shake256('060960864801650304020c', 64);

  const MlDsaPreHash(this._oidHex, this.length);
  final String _oidHex;
  final int length;

  Uint8List get oid => Uint8List.fromList([
    for (var i = 0; i < _oidHex.length; i += 2)
      int.parse(_oidHex.substring(i, i + 2), radix: 16),
  ]);

  Uint8List hash(Uint8List m) {
    switch (this) {
      case sha256:
        return Sha256.sha256.digest(m);
      case sha512:
        return Sha512.sha512.digest(m);
      case shake128:
        return _shake(128, [m], 32);
      case shake256:
        return _shake(256, [m], 64);
    }
  }
}

/// ML-DSA with one of the three parameter sets of FIPS 204.
class MlDsa {
  final String name;
  final int k, l, eta, tau, beta, gamma1, gamma2, omega, lambda;

  const MlDsa._(
    this.name,
    this.k,
    this.l,
    this.eta,
    this.tau,
    this.beta,
    this.gamma1,
    this.gamma2,
    this.omega,
    this.lambda,
  );

  static const mlDsa44 = MlDsa._(
    'ML-DSA-44',
    4,
    4,
    2,
    39,
    78,
    1 << 17,
    (_q - 1) ~/ 88,
    80,
    128,
  );
  static const mlDsa65 = MlDsa._(
    'ML-DSA-65',
    6,
    5,
    4,
    49,
    196,
    1 << 19,
    (_q - 1) ~/ 32,
    55,
    192,
  );
  static const mlDsa87 = MlDsa._(
    'ML-DSA-87',
    8,
    7,
    2,
    60,
    120,
    1 << 19,
    (_q - 1) ~/ 32,
    75,
    256,
  );

  static const int seedLength = 32;

  int get _etaBits => _bitlen(2 * eta);
  int get _zBits => 1 + _bitlen(gamma1 - 1);
  int get _w1Bits => _bitlen((_q - 1) ~/ (2 * gamma2) - 1);
  int get _cTildeLength => lambda ~/ 4;

  int get publicKeyLength => 32 + 320 * k;
  int get privateKeyLength => 128 + 32 * ((k + l) * _etaBits + 13 * k);
  int get signatureLength => _cTildeLength + 32 * l * _zBits + omega + k;

  // ---- sampling

  List<List<_Poly>> _expandA(Uint8List rho) => [
    for (var r = 0; r < k; r++)
      [for (var s = 0; s < l; s++) _rejNtt(rho, s, r)],
  ];

  static _Poly _rejNtt(Uint8List rho, int s, int r) {
    final xof = Shake.shake128.start()
      ..add(Uint8List.sublistView(rho, 0, 32))
      ..add([s, r]);
    final a = _Poly(_n);
    final buf = Uint8List(168);
    var j = 0;
    while (j < _n) {
      buf.setAll(0, xof.read(168));
      for (var p = 0; p + 3 <= 168 && j < _n; p += 3) {
        final c = buf[p] | (buf[p + 1] << 8) | ((buf[p + 2] & 0x7f) << 16);
        if (c < _q) a[j++] = c;
      }
    }
    return a;
  }

  _Poly _rejBounded(Uint8List rhoPrime, int nonce) {
    final xof = Shake.shake256.start()
      ..add(Uint8List.sublistView(rhoPrime, 0, 64))
      ..add([nonce & 0xff, nonce >> 8]);
    final a = _Poly(_n);
    final buf = Uint8List(136);
    var j = 0;
    while (j < _n) {
      buf.setAll(0, xof.read(136));
      for (var p = 0; p < 136 && j < _n; p++) {
        for (final z in [buf[p] & 0x0f, buf[p] >> 4]) {
          if (j >= _n) break;
          if (eta == 2) {
            if (z < 15) {
              // 2 - (z mod 5); z mod 5 by multiplication (z < 15).
              final m5 = z - 5 * ((z * 13) >> 6);
              a[j++] = _csub(2 - m5 + _q);
            }
          } else if (z < 9) {
            a[j++] = _csub(4 - z + _q);
          }
        }
      }
    }
    return a;
  }

  List<_Poly> _expandMask(Uint8List rho2, int kappa) => [
    for (var r = 0; r < l; r++)
      () {
        final v = _unpack(
          _shake(256, [
            rho2,
            [(kappa + r) & 0xff, (kappa + r) >> 8],
          ], 32 * _zBits),
          0,
          _zBits,
          _n,
        );
        final p = _Poly(_n);
        for (var j = 0; j < _n; j++) {
          p[j] = _csub(gamma1 - v[j] + _q);
        }
        return p;
      }(),
  ];

  _Poly _sampleInBall(Uint8List cTilde) {
    final xof = Shake.shake256.start()..add(cTilde);
    final buf = Uint8List(136);
    buf.setAll(0, xof.read(136));
    var pos = 8;
    int next() {
      if (pos == 136) {
        buf.setAll(0, xof.read(136));
        pos = 0;
      }
      return buf[pos++];
    }

    final signs = Uint8List.fromList(buf.sublist(0, 8));
    final c = _Poly(_n);
    for (var i = _n - tau; i < _n; i++) {
      var j = next();
      while (j > i) {
        j = next();
      }
      c[i] = c[j];
      final bit = i + tau - _n;
      final h = ((signs[bit >> 3] & 0xff) >> (bit & 7)) & 1;
      c[j] = h == 1 ? _q - 1 : 1;
    }
    return c;
  }

  // ---- rounding

  (int, int) _decompose(int a) {
    var a1 = (a + 127) >> 7;
    if (gamma2 == (_q - 1) ~/ 32) {
      a1 = ((a1 * 1025 + (1 << 21)) >> 22) & 15;
    } else {
      a1 = (a1 * 11275 + (1 << 23)) >> 24;
      a1 ^= a1 * ctIsNegative(43 - a1);
    }
    var a0 = a - a1 * 2 * gamma2;
    a0 -= _q * ctIsNegative(_halfQ - a0);
    return (a1, a0);
  }

  int _highBits(int a) => _decompose(a).$1;

  int _useHint(int h, int r) {
    final m = (_q - 1) ~/ (2 * gamma2);
    final (r1, r0) = _decompose(r);
    if (h == 0) return r1;
    return r0 > 0 ? (r1 + 1) % m : (r1 - 1 + m) % m;
  }

  // ---- encodings

  Uint8List _pkEncode(Uint8List rho, List<_Poly> t1) {
    final pk = Uint8List(publicKeyLength)..setRange(0, 32, rho);
    for (var i = 0; i < k; i++) {
      _pack(t1[i], 10, pk, 32 + 320 * i);
    }
    return pk;
  }

  Uint8List _skEncode(
    Uint8List rho,
    Uint8List key,
    Uint8List tr,
    List<_Poly> s1,
    List<_Poly> s2,
    List<_Poly> t0,
  ) {
    final sk = Uint8List(privateKeyLength)
      ..setRange(0, 32, rho)
      ..setRange(32, 64, key)
      ..setRange(64, 128, tr);
    var off = 128;
    final eb = _etaBits;
    for (final p in [...s1, ...s2]) {
      _pack([for (final x in p) eta - _center(x)], eb, sk, off);
      off += 32 * eb;
    }
    for (final p in t0) {
      _pack([for (final x in p) (1 << 12) - _center(x)], 13, sk, off);
      off += 32 * 13;
    }
    return sk;
  }

  // ---- key generation

  /// A new random seed ξ (32 bytes). Store the seed, not the expanded key.
  Uint8List generateSeed({RandomBytes? random}) =>
      (random ?? OsRandom.instance).nextBytes(seedLength);

  /// ML-DSA.KeyGen_internal(ξ): (public key, private key).
  (Uint8List publicKey, Uint8List privateKey) keyPairFromSeed(Uint8List seed) {
    if (seed.length != seedLength) {
      throw MlDsaException('seed must be $seedLength bytes');
    }
    final h = _shake(256, [
      seed,
      [k, l],
    ], 128);
    final rho = Uint8List.sublistView(h, 0, 32);
    final rhoPrime = Uint8List.sublistView(h, 32, 96);
    final key = Uint8List.sublistView(h, 96, 128);
    final a = _expandA(rho);
    final s1 = [for (var r = 0; r < l; r++) _rejBounded(rhoPrime, r)];
    final s2 = [for (var r = 0; r < k; r++) _rejBounded(rhoPrime, r + l)];
    final s1Hat = [for (final p in s1) _copy(p)..let(_ntt)];
    final t1 = <_Poly>[], t0 = <_Poly>[];
    for (var i = 0; i < k; i++) {
      final t = _Poly(_n);
      for (var j = 0; j < l; j++) {
        _accPointwise(t, a[i][j], s1Hat[j]);
      }
      _invNtt(t);
      final hi = _Poly(_n), lo = _Poly(_n);
      for (var j = 0; j < _n; j++) {
        final r = _add(t[j], s2[i][j]);
        var r0 = r & 0x1fff;
        r0 -= 0x2000 * ctIsNegative(4096 - r0); // centered mod 2^13
        hi[j] = ctShr(r - r0, _d); // r - r0 >= 0
        lo[j] = _csub(r0 + _q);
      }
      t1.add(hi);
      t0.add(lo);
    }
    final pk = _pkEncode(rho, t1);
    final tr = _shake(256, [pk], 64);
    final sk = _skEncode(rho, key, tr, s1, s2, t0);
    for (final p in [...s1, ...s2, ...s1Hat, ...t0]) {
      p.fillRange(0, _n, 0);
    }
    h.fillRange(0, h.length, 0);
    return (pk, sk);
  }

  // ---- signing: the per-polynomial steps on secret data, in constant
  // time (also measured on their own by tool/timing, see the *ForTest
  // functions at the end of this file).

  // z = y + c·s1 and its rejection check (||z||inf >= gamma1 - beta).
  int _zRow(_Poly y, _Poly cs1, _Poly z) {
    var reject = 0;
    for (var i = 0; i < _n; i++) {
      z[i] = _add(y[i], cs1[i]);
      reject |= ctIsNegative(gamma1 - beta - 1 - _abs(_center(z[i])));
    }
    return reject;
  }

  // One row of hints: r = w - c·s2, the rejection checks on LowBits(r) and
  // on c·t0, and MakeHint(-c·t0, r + c·t0). Returns (reject, hint weight).
  (int, int) _hintRow(_Poly w, _Poly cs2, _Poly ct0, _Poly hRow) {
    var reject = 0, weight = 0;
    for (var j = 0; j < _n; j++) {
      final r = _sub(w[j], cs2[j]);
      final (r1, r0) = _decompose(r);
      reject |= ctIsNegative(gamma2 - beta - 1 - _abs(r0));
      reject |= ctIsNegative(gamma2 - 1 - _abs(_center(ct0[j])));
      // MakeHint(-ct0, r + ct0) = HighBits(r + ct0) != HighBits(r)
      final v1 = _highBits(_add(r, ct0[j]));
      final diff = v1 ^ r1;
      final hbit = ctIsNegative(-diff);
      hRow[j] = hbit;
      weight += hbit;
    }
    return (reject, weight);
  }

  // BitPack(z, gamma1 - 1, gamma1) into [out] at [off].
  void _packZ(_Poly z, Uint8List out, int off) {
    final v = _Poly(_n);
    for (var i = 0; i < _n; i++) {
      v[i] = gamma1 - _center(z[i]);
    }
    _pack(v, _zBits, out, off);
  }

  // ---- signing

  (Uint8List, Uint8List, Uint8List, List<_Poly>, List<_Poly>, List<_Poly>)
  _skDecode(Uint8List sk) {
    if (sk.length != privateKeyLength) {
      throw MlDsaException('private key must be $privateKeyLength bytes');
    }
    final rho = Uint8List.sublistView(sk, 0, 32);
    final key = Uint8List.sublistView(sk, 32, 64);
    final tr = Uint8List.sublistView(sk, 64, 128);
    var off = 128;
    final eb = _etaBits;
    var bad = 0;
    List<_Poly> polys(int count) {
      final out = <_Poly>[];
      for (var i = 0; i < count; i++) {
        final v = _unpack(sk, off, eb, _n);
        off += 32 * eb;
        final p = _Poly(_n);
        for (var j = 0; j < _n; j++) {
          bad |= ctIsNegative(2 * eta - v[j]); // v > 2·eta: out of range
          p[j] = _csub(eta - v[j] + _q);
        }
        out.add(p);
      }
      return out;
    }

    final s1 = polys(l), s2 = polys(k);
    final t0 = <_Poly>[];
    for (var i = 0; i < k; i++) {
      final v = _unpack(sk, off, 13, _n);
      off += 32 * 13;
      final p = _Poly(_n);
      for (var j = 0; j < _n; j++) {
        p[j] = _csub((1 << 12) - v[j] + _q);
      }
      t0.add(p);
    }
    if (bad != 0) throw MlDsaException('private key coefficients out of range');
    return (rho, key, tr, s1, s2, t0);
  }

  static Uint8List _messagePrefix(int phFlag, Uint8List? context) {
    final ctx = context ?? Uint8List(0);
    if (ctx.length > 255) throw MlDsaException('context longer than 255 bytes');
    return Uint8List.fromList([phFlag, ctx.length, ...ctx]);
  }

  Uint8List _mu(Uint8List tr, List<Uint8List> mPrime) =>
      _shake(256, [tr, ...mPrime], 64);

  // [probe] (timing tests only, see [mlDsaSignAttemptForTest]): run the
  // first attempt to the end whatever its rejection checks give, without
  // encoding the hints, and return it. Never a signature.
  Uint8List _signMu(
    Uint8List sk,
    Uint8List mu,
    Uint8List rnd, {
    bool probe = false,
  }) {
    final (rho, key, tr, s1, s2, t0) = _skDecode(sk);
    final s1Hat = [for (final p in s1) _copy(p)..let(_ntt)];
    final s2Hat = [for (final p in s2) _copy(p)..let(_ntt)];
    final t0Hat = [for (final p in t0) _copy(p)..let(_ntt)];
    final a = _expandA(rho);
    final rho2 = _shake(256, [key, rnd, mu], 64);
    for (var kappa = 0, attempt = 0; ; kappa += l, attempt++) {
      if (attempt > 10000) throw StateError('ML-DSA signing did not finish');
      final y = _expandMask(rho2, kappa);
      final yHat = [for (final p in y) _copy(p)..let(_ntt)];
      final w = <_Poly>[];
      final w1 = <List<int>>[];
      for (var i = 0; i < k; i++) {
        final t = _Poly(_n);
        for (var j = 0; j < l; j++) {
          _accPointwise(t, a[i][j], yHat[j]);
        }
        _invNtt(t);
        w.add(t);
        w1.add([for (final x in t) _highBits(x)]);
      }
      final w1Enc = Uint8List(32 * k * _w1Bits);
      for (var i = 0; i < k; i++) {
        _pack(w1[i], _w1Bits, w1Enc, 32 * _w1Bits * i);
      }
      final cTilde = _shake(256, [mu, w1Enc], _cTildeLength);
      final cHat = _sampleInBall(cTilde)..let(_ntt);
      var reject = 0;
      final z = <_Poly>[];
      for (var j = 0; j < l; j++) {
        final cs1 = _pointwise(cHat, s1Hat[j])..let(_invNtt);
        final zz = _Poly(_n);
        reject |= _zRow(y[j], cs1, zz);
        z.add(zz);
      }
      final hints = <_Poly>[];
      var weight = 0;
      for (var i = 0; i < k; i++) {
        final cs2 = _pointwise(cHat, s2Hat[i])..let(_invNtt);
        final ct0 = _pointwise(cHat, t0Hat[i])..let(_invNtt);
        final hRow = _Poly(_n);
        final (rej, wt) = _hintRow(w[i], cs2, ct0, hRow);
        reject |= rej;
        weight += wt;
        hints.add(hRow);
      }
      reject |= ctIsNegative(omega - weight);
      if (reject != 0 && !probe) continue;
      // sigEncode
      final sig = Uint8List(signatureLength)
        ..setRange(0, _cTildeLength, cTilde);
      var off = _cTildeLength;
      for (final p in z) {
        _packZ(p, sig, off);
        off += 32 * _zBits;
      }
      // The hints are public once the signature is accepted.
      var idx = 0;
      for (var i = 0; i < k && !probe; i++) {
        for (var j = 0; j < _n; j++) {
          if (hints[i][j] == 1) sig[off + idx++] = j;
        }
        sig[off + omega + i] = idx;
      }
      for (final p in [
        ...s1,
        ...s2,
        ...t0,
        ...s1Hat,
        ...s2Hat,
        ...t0Hat,
        ...y,
      ]) {
        p.fillRange(0, _n, 0);
      }
      rho2.fillRange(0, rho2.length, 0);
      if (probe) sig[0] ^= reject;
      return sig;
    }
  }

  /// Recomputes the public key from an expanded private key and checks the
  /// key's consistency (t0 and tr must match s1, s2 and ρ, as RFC 9881
  /// recommends for keys imported without their seed). Throws
  /// [MlDsaException] if the key is inconsistent.
  Uint8List publicKeyFromPrivateKey(Uint8List privateKey) {
    final (rho, _, tr, s1, s2, t0) = _skDecode(privateKey);
    final a = _expandA(rho);
    final s1Hat = [for (final p in s1) _copy(p)..let(_ntt)];
    final t1 = <_Poly>[];
    var bad = 0;
    for (var i = 0; i < k; i++) {
      final t = _Poly(_n);
      for (var j = 0; j < l; j++) {
        _accPointwise(t, a[i][j], s1Hat[j]);
      }
      _invNtt(t);
      final hi = _Poly(_n);
      for (var j = 0; j < _n; j++) {
        final r = _add(t[j], s2[i][j]);
        var r0 = r & 0x1fff;
        r0 -= 0x2000 * ctIsNegative(4096 - r0);
        hi[j] = ctShr(r - r0, _d); // r - r0 >= 0
        bad |= _csub(r0 + _q) ^ t0[i][j];
      }
      t1.add(hi);
    }
    final pk = _pkEncode(rho, t1);
    final tr2 = _shake(256, [pk], 64);
    for (var i = 0; i < 64; i++) {
      bad |= tr2[i] ^ tr[i];
    }
    for (final p in [...s1, ...s2, ...t0, ...s1Hat]) {
      p.fillRange(0, _n, 0);
    }
    if (bad != 0) throw MlDsaException('inconsistent private key');
    return pk;
  }

  Uint8List _rnd(bool deterministic, RandomBytes? random) => deterministic
      ? Uint8List(32)
      : (random ?? OsRandom.instance).nextBytes(32);

  /// ML-DSA.Sign: hedged by default (fresh randomness mixed with the key),
  /// deterministic if [deterministic]. [context] up to 255 bytes.
  Uint8List sign(
    Uint8List privateKey,
    Uint8List message, {
    Uint8List? context,
    bool deterministic = false,
    RandomBytes? random,
  }) {
    final prefix = _messagePrefix(0, context);
    final (_, _, tr, _, _, _) = _skDecode(privateKey);
    return _signMu(
      privateKey,
      _mu(tr, [prefix, message]),
      _rnd(deterministic, random),
    );
  }

  /// ML-DSA.Sign_internal with a given 32-byte [rnd] (test vectors).
  Uint8List signInternal(
    Uint8List privateKey,
    Uint8List mPrime,
    Uint8List rnd,
  ) {
    final (_, _, tr, _, _, _) = _skDecode(privateKey);
    return _signMu(privateKey, _mu(tr, [mPrime]), rnd);
  }

  /// Signs an externally computed μ = SHAKE256(tr || M', 64) (FIPS 204,
  /// "external μ").
  Uint8List signMu(Uint8List privateKey, Uint8List mu, Uint8List rnd) {
    if (mu.length != 64) throw MlDsaException('mu must be 64 bytes');
    if (rnd.length != 32) throw MlDsaException('rnd must be 32 bytes');
    return _signMu(privateKey, mu, rnd);
  }

  /// HashML-DSA.Sign with pre-hash [preHash].
  Uint8List signPrehashed(
    Uint8List privateKey,
    Uint8List message,
    MlDsaPreHash preHash, {
    Uint8List? context,
    bool deterministic = false,
    RandomBytes? random,
  }) {
    final prefix = _messagePrefix(1, context);
    final (_, _, tr, _, _, _) = _skDecode(privateKey);
    return _signMu(
      privateKey,
      _mu(tr, [prefix, preHash.oid, preHash.hash(message)]),
      _rnd(deterministic, random),
    );
  }

  // ---- verification

  bool _verifyMu(Uint8List publicKey, Uint8List mu, Uint8List sig) {
    if (sig.length != signatureLength) return false;
    final rho = Uint8List.sublistView(publicKey, 0, 32);
    final t1 = [
      for (var i = 0; i < k; i++) _unpack(publicKey, 32 + 320 * i, 10, _n),
    ];
    final cTilde = Uint8List.sublistView(sig, 0, _cTildeLength);
    var off = _cTildeLength;
    final z = <_Poly>[];
    for (var j = 0; j < l; j++) {
      final v = _unpack(sig, off, _zBits, _n);
      off += 32 * _zBits;
      final p = _Poly(_n);
      for (var i = 0; i < _n; i++) {
        final c = gamma1 - v[i];
        if (c.abs() >= gamma1 - beta) return false;
        p[i] = _csub(c + _q);
      }
      z.add(p);
    }
    // HintBitUnpack
    final h = [for (var i = 0; i < k; i++) List<int>.filled(_n, 0)];
    var index = 0;
    for (var i = 0; i < k; i++) {
      final end = sig[off + omega + i];
      if (end < index || end > omega) return false;
      final first = index;
      while (index < end) {
        if (index > first && sig[off + index - 1] >= sig[off + index]) {
          return false;
        }
        h[i][sig[off + index]] = 1;
        index++;
      }
    }
    for (var i = index; i < omega; i++) {
      if (sig[off + i] != 0) return false;
    }
    final a = _expandA(rho);
    final cHat = _sampleInBall(cTilde)..let(_ntt);
    for (final p in z) {
      _ntt(p);
    }
    final w1Enc = Uint8List(32 * k * _w1Bits);
    for (var i = 0; i < k; i++) {
      final w = _Poly(_n);
      for (var j = 0; j < l; j++) {
        _accPointwise(w, a[i][j], z[j]);
      }
      final t = _Poly(_n);
      for (var j = 0; j < _n; j++) {
        t[j] = t1[i][j] << _d;
      }
      _ntt(t);
      for (var j = 0; j < _n; j++) {
        w[j] = _sub(w[j], _mul(cHat[j], t[j]));
      }
      _invNtt(w);
      _pack(
        [for (var j = 0; j < _n; j++) _useHint(h[i][j], w[j])],
        _w1Bits,
        w1Enc,
        32 * _w1Bits * i,
      );
    }
    final c2 = _shake(256, [mu, w1Enc], _cTildeLength);
    var diff = 0;
    for (var i = 0; i < _cTildeLength; i++) {
      diff |= c2[i] ^ cTilde[i];
    }
    return diff == 0;
  }

  bool _checkPk(Uint8List pk) => pk.length == publicKeyLength;

  /// ML-DSA.Verify.
  bool verify(
    Uint8List publicKey,
    Uint8List message,
    Uint8List signature, {
    Uint8List? context,
  }) {
    if (!_checkPk(publicKey)) return false;
    if ((context?.length ?? 0) > 255) return false;
    final tr = _shake(256, [publicKey], 64);
    return _verifyMu(
      publicKey,
      _mu(tr, [_messagePrefix(0, context), message]),
      signature,
    );
  }

  /// HashML-DSA.Verify.
  bool verifyPrehashed(
    Uint8List publicKey,
    Uint8List message,
    Uint8List signature,
    MlDsaPreHash preHash, {
    Uint8List? context,
  }) {
    if (!_checkPk(publicKey)) return false;
    if ((context?.length ?? 0) > 255) return false;
    final tr = _shake(256, [publicKey], 64);
    return _verifyMu(
      publicKey,
      _mu(tr, [_messagePrefix(1, context), preHash.oid, preHash.hash(message)]),
      signature,
    );
  }

  /// Verifies a signature of an externally computed μ.
  bool verifyMu(Uint8List publicKey, Uint8List mu, Uint8List signature) =>
      _checkPk(publicKey) &&
      mu.length == 64 &&
      _verifyMu(publicKey, mu, signature);
}

/// For timing tests only (tool/timing/ct_timing.dart): one signing attempt
/// of [p] with [privateKey] (the first, kappa = 0) run to the end whatever
/// its rejection checks give: key decoding, the NTTs, w and HighBits, the
/// rejection checks, MakeHint and the packing of z. The hints are not
/// encoded. The result is not a signature. Not exported by the library.
Uint8List mlDsaSignAttemptForTest(
  MlDsa p,
  Uint8List privateKey,
  Uint8List mu,
  Uint8List rnd,
) => p._signMu(privateKey, mu, rnd, probe: true);

/// For timing tests only: [MlDsa]'s z = y + c·s1 with its rejection check,
/// on one polynomial. Not exported by the library.
int mlDsaZRowForTest(MlDsa p, Int32List y, Int32List cs1, Int32List z) =>
    p._zRow(y, cs1, z);

/// For timing tests only: one row of the signing rejection checks and
/// MakeHint (Decompose, HighBits, the sign masks). Not exported.
int mlDsaHintRowForTest(
  MlDsa p,
  Int32List w,
  Int32List cs2,
  Int32List ct0,
  Int32List hints,
) {
  final (reject, weight) = p._hintRow(w, cs2, ct0, hints);
  return reject ^ weight;
}

/// For timing tests only: the bit packing of z in a signature. Not exported.
void mlDsaPackZForTest(MlDsa p, Int32List z, Uint8List out) =>
    p._packZ(z, out, 0);

/// For timing tests only: decoding of an expanded private key (the
/// unpacking and range checks of s1, s2, t0). Not exported.
int mlDsaSkDecodeForTest(MlDsa p, Uint8List privateKey) =>
    p._skDecode(privateKey).$4[0][0];

extension<T> on T {
  T let(void Function(T) f) {
    f(this);
    return this;
  }
}
