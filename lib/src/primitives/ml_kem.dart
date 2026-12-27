// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// ML-KEM (FIPS 203): ML-KEM-512, ML-KEM-768 and ML-KEM-1024.
///
/// Constant time with respect to secret data on the VM, under dart2js and
/// under dart2wasm: no division or modulo by q touches a secret (Barrett
/// reduction and compression by multiplication, against "KyberSlash"),
/// shifts of values above 32 bits are replaced by exact multiplications on
/// JavaScript, samples of secrets use bit operations only, and
/// decapsulation compares ciphertexts and selects the key without
/// branching. Input checks of FIPS 203 section 7 (encapsulation key
/// modulus check, decapsulation key hash check, lengths) are applied.
library src.primitives.ml_kem;

import 'dart:typed_data';

import '../hash/sha3.dart';

import '../foundation/os_random.dart';
import '../foundation/bytes.dart';

const int _q = 3329;
const int _n = 256;

// 64-bit integers (VM, wasm) or JavaScript numbers (dart2js).
const bool _wide = 9007199254740992 + 1 != 9007199254740992;

// floor(x / 2^26) and floor(x / 2^32) for 0 <= x < 2^53, exact everywhere
// (multiplication by a power of two is exact in floating point).
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int _shr26(int x) => _wide ? x >> 26 : (x * (1 / 67108864)).floor();
int _shr32(int x) => _wide ? x >> 32 : (x * (1 / 4294967296)).floor();

// x - q if x >= q (x < 2q), without branching.
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int _csub(int x) {
  final d = x - _q;
  return d + _q * ctIsNegative(d);
}

// x mod q for 0 <= x < 2^24 (Barrett; r in [0, 4049] before _csub).
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int _reduce(int x) => _csub(x - _shr26(x * 20158) * _q);

int _mul(int a, int b) => _reduce(a * b);

// round(2^d * x / q) mod 2^d for 0 <= x < q, d <= 11, by multiplication
// (checked exhaustively for d = 1, 4, 5, 10, 11).
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int _compress(int x, int d) =>
    _shr32(((x << d) + 1664) * 1290168) & ((1 << d) - 1);

// round(q * y / 2^d); y is public (ciphertext).
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int _decompress(int y, int d) => (_q * y + (1 << (d - 1))) >> d;

const _zetas = <int>[
  1,
  1729,
  2580,
  3289,
  2642,
  630,
  1897,
  848,
  1062,
  1919,
  193,
  797,
  2786,
  3260,
  569,
  1746,
  296,
  2447,
  1339,
  1476,
  3046,
  56,
  2240,
  1333,
  1426,
  2094,
  535,
  2882,
  2393,
  2879,
  1974,
  821,
  289,
  331,
  3253,
  1756,
  1197,
  2304,
  2277,
  2055,
  650,
  1977,
  2513,
  632,
  2865,
  33,
  1320,
  1915,
  2319,
  1435,
  807,
  452,
  1438,
  2868,
  1534,
  2402,
  2647,
  2617,
  1481,
  648,
  2474,
  3110,
  1227,
  910,
  17,
  2761,
  583,
  2649,
  1637,
  723,
  2288,
  1100,
  1409,
  2662,
  3281,
  233,
  756,
  2156,
  3015,
  3050,
  1703,
  1651,
  2789,
  1789,
  1847,
  952,
  1461,
  2687,
  939,
  2308,
  2437,
  2388,
  733,
  2337,
  268,
  641,
  1584,
  2298,
  2037,
  3220,
  375,
  2549,
  2090,
  1645,
  1063,
  319,
  2773,
  757,
  2099,
  561,
  2466,
  2594,
  2804,
  1092,
  403,
  1026,
  1143,
  2150,
  2775,
  886,
  1722,
  1212,
  1874,
  1029,
  2110,
  2935,
  885,
  2154,
];
const _gammas = <int>[
  17,
  3312,
  2761,
  568,
  583,
  2746,
  2649,
  680,
  1637,
  1692,
  723,
  2606,
  2288,
  1041,
  1100,
  2229,
  1409,
  1920,
  2662,
  667,
  3281,
  48,
  233,
  3096,
  756,
  2573,
  2156,
  1173,
  3015,
  314,
  3050,
  279,
  1703,
  1626,
  1651,
  1678,
  2789,
  540,
  1789,
  1540,
  1847,
  1482,
  952,
  2377,
  1461,
  1868,
  2687,
  642,
  939,
  2390,
  2308,
  1021,
  2437,
  892,
  2388,
  941,
  733,
  2596,
  2337,
  992,
  268,
  3061,
  641,
  2688,
  1584,
  1745,
  2298,
  1031,
  2037,
  1292,
  3220,
  109,
  375,
  2954,
  2549,
  780,
  2090,
  1239,
  1645,
  1684,
  1063,
  2266,
  319,
  3010,
  2773,
  556,
  757,
  2572,
  2099,
  1230,
  561,
  2768,
  2466,
  863,
  2594,
  735,
  2804,
  525,
  1092,
  2237,
  403,
  2926,
  1026,
  2303,
  1143,
  2186,
  2150,
  1179,
  2775,
  554,
  886,
  2443,
  1722,
  1607,
  1212,
  2117,
  1874,
  1455,
  1029,
  2300,
  2110,
  1219,
  2935,
  394,
  885,
  2444,
  2154,
  1175,
];

typedef _Poly = Int32List;

void _ntt(_Poly f) {
  var i = 1;
  for (var len = 128; len >= 2; len >>= 1) {
    for (var start = 0; start < _n; start += 2 * len) {
      final zeta = _zetas[i++];
      for (var j = start; j < start + len; j++) {
        final t = _mul(zeta, f[j + len]);
        f[j + len] = _csub(f[j] - t + _q);
        f[j] = _csub(f[j] + t);
      }
    }
  }
}

void _invNtt(_Poly f) {
  var i = 127;
  for (var len = 2; len <= 128; len <<= 1) {
    for (var start = 0; start < _n; start += 2 * len) {
      final zeta = _zetas[i--];
      for (var j = start; j < start + len; j++) {
        final t = f[j];
        f[j] = _csub(t + f[j + len]);
        f[j + len] = _mul(zeta, _csub(f[j + len] - t + _q));
      }
    }
  }
  for (var j = 0; j < _n; j++) {
    f[j] = _mul(f[j], 3303);
  }
}

// h += f * g in the NTT domain.
void _mulAcc(_Poly h, _Poly f, _Poly g) {
  for (var i = 0; i < 128; i++) {
    final a0 = f[2 * i], a1 = f[2 * i + 1], b0 = g[2 * i], b1 = g[2 * i + 1];
    final c0 = _csub(_mul(a0, b0) + _mul(_mul(a1, b1), _gammas[i]));
    final c1 = _csub(_mul(a0, b1) + _mul(a1, b0));
    h[2 * i] = _csub(h[2 * i] + c0);
    h[2 * i + 1] = _csub(h[2 * i + 1] + c1);
  }
}

void _addTo(_Poly h, _Poly f) {
  for (var j = 0; j < _n; j++) {
    h[j] = _csub(h[j] + f[j]);
  }
}

void _encode(_Poly f, int d, Uint8List out, int off) {
  var acc = 0, bits = 0, o = off;
  for (var i = 0; i < _n; i++) {
    acc |= f[i] << bits;
    bits += d;
    while (bits >= 8) {
      out[o++] = acc & 0xff;
      acc >>= 8;
      bits -= 8;
    }
  }
}

_Poly _decode(Uint8List b, int off, int d) {
  final f = _Poly(_n);
  var acc = 0, bits = 0, o = off;
  final mask = (1 << d) - 1;
  for (var i = 0; i < _n; i++) {
    while (bits < d) {
      acc |= b[o++] << bits;
      bits += 8;
    }
    f[i] = acc & mask;
    acc >>= d;
    bits -= d;
  }
  return f;
}

Uint8List _shake(int bits, List<Uint8List> parts, int length) {
  final d = (bits == 128 ? Shake.shake128 : Shake.shake256).start();
  for (final p in parts) {
    d.add(p);
  }
  return d.read(length);
}

Uint8List _sha3(int bits, List<Uint8List> parts) {
  final d = (bits == 256 ? Sha3.sha3_256 : Sha3.sha3_512).start();
  for (final p in parts) {
    d.add(p);
  }
  return d.close();
}

// SampleNTT (rejection sampling from SHAKE128; public data).
_Poly _sampleNtt(Uint8List rho, int j, int i) {
  final xof = Shake.shake128.start()
    ..add(Uint8List.sublistView(rho, 0, 32))
    ..add([j, i]);
  final f = _Poly(_n);
  final buf = Uint8List(168);
  var k = 0;
  while (k < _n) {
    buf.setAll(0, xof.read(168));
    for (var p = 0; p + 3 <= 168 && k < _n; p += 3) {
      final d1 = buf[p] | ((buf[p + 1] & 0x0f) << 8);
      final d2 = (buf[p + 1] >> 4) | (buf[p + 2] << 4);
      if (d1 < _q) f[k++] = d1;
      if (d2 < _q && k < _n) f[k++] = d2;
    }
  }
  return f;
}

// SamplePolyCBD_eta from 64·eta bytes (secret: bit operations only).
_Poly _cbd(Uint8List b, int eta) {
  final f = _Poly(_n);
  for (var i = 0; i < _n; i++) {
    var x = 0, y = 0;
    for (var j = 0; j < eta; j++) {
      final p = 2 * i * eta + j;
      x += (b[p >> 3] >> (p & 7)) & 1;
      final r = p + eta;
      y += (b[r >> 3] >> (r & 7)) & 1;
    }
    f[i] = _csub(x - y + _q);
  }
  return f;
}

/// The input is not a valid ML-KEM key or ciphertext (wrong length,
/// failed modulus or hash check).
class MlKemException implements Exception {
  final String message;
  MlKemException(this.message);
  @override
  String toString() => 'MlKemException: $message';
}

/// ML-KEM with one of the three parameter sets of FIPS 203.
class MlKem {
  final String name;
  final int k, eta1, du, dv;
  static const int _eta2 = 2;

  const MlKem._(this.name, this.k, this.eta1, this.du, this.dv);

  static const mlKem512 = MlKem._('ML-KEM-512', 2, 3, 10, 4);
  static const mlKem768 = MlKem._('ML-KEM-768', 3, 2, 10, 4);
  static const mlKem1024 = MlKem._('ML-KEM-1024', 4, 2, 11, 5);

  /// Length of the seed (d || z) a key pair is derived from.
  static const int seedLength = 64;
  static const int sharedSecretLength = 32;

  int get encapsulationKeyLength => 384 * k + 32;
  int get decapsulationKeyLength => 768 * k + 96;
  int get ciphertextLength => 32 * (du * k + dv);

  List<List<_Poly>> _matrix(Uint8List rho) => [
    for (var i = 0; i < k; i++)
      [for (var j = 0; j < k; j++) _sampleNtt(rho, j, i)],
  ];

  _Poly _prfCbd(Uint8List s, int n, int eta) => _cbd(
    _shake(256, [
      s,
      Uint8List.fromList([n]),
    ], 64 * eta),
    eta,
  );

  /// A new random seed (64 bytes) from [random] (default: the operating
  /// system). Store the seed, not the expanded key: FIPS 203 allows it,
  /// and it is the smallest and safest form.
  Uint8List generateSeed({RandomBytes? random}) =>
      (random ?? OsRandom.instance).nextBytes(seedLength);

  /// ML-KEM.KeyGen_internal(d, z) from a 64-byte seed d || z: returns the
  /// encapsulation key and the (expanded) decapsulation key.
  (Uint8List encapsulationKey, Uint8List decapsulationKey) keyPairFromSeed(
    Uint8List seed,
  ) {
    if (seed.length != seedLength) {
      throw MlKemException('seed must be $seedLength bytes');
    }
    final d = Uint8List.sublistView(seed, 0, 32);
    final z = Uint8List.sublistView(seed, 32, 64);
    final g = _sha3(512, [
      d,
      Uint8List.fromList([k]),
    ]);
    final rho = Uint8List.sublistView(g, 0, 32);
    final sigma = Uint8List.sublistView(g, 32, 64);
    final a = _matrix(rho);
    var nonce = 0;
    final s = [for (var i = 0; i < k; i++) _prfCbd(sigma, nonce++, eta1)];
    final e = [for (var i = 0; i < k; i++) _prfCbd(sigma, nonce++, eta1)];
    s.forEach(_ntt);
    e.forEach(_ntt);
    final ek = Uint8List(encapsulationKeyLength);
    final dkPke = Uint8List(384 * k);
    for (var i = 0; i < k; i++) {
      final t = Int32List.fromList(e[i]);
      for (var j = 0; j < k; j++) {
        _mulAcc(t, a[i][j], s[j]);
      }
      _encode(t, 12, ek, 384 * i);
      _encode(s[i], 12, dkPke, 384 * i);
    }
    ek.setRange(384 * k, 384 * k + 32, rho);
    final dk = Uint8List(decapsulationKeyLength)
      ..setRange(0, 384 * k, dkPke)
      ..setRange(384 * k, 768 * k + 32, ek)
      ..setRange(768 * k + 32, 768 * k + 64, _sha3(256, [ek]))
      ..setRange(768 * k + 64, 768 * k + 96, z);
    for (final p in [...s, ...e]) {
      p.fillRange(0, _n, 0);
    }
    dkPke.fillRange(0, dkPke.length, 0);
    g.fillRange(0, 64, 0);
    return (ek, dk);
  }

  /// FIPS 203, 7.2: length and modulus check of an encapsulation key.
  void checkEncapsulationKey(Uint8List ek) {
    if (ek.length != encapsulationKeyLength) {
      throw MlKemException(
        'encapsulation key must be '
        '$encapsulationKeyLength bytes',
      );
    }
    // ByteEncode12(ByteDecode12(ek)) == ek holds exactly when every
    // 12-bit value is below q.
    for (var i = 0; i < k; i++) {
      final t = _decode(ek, 384 * i, 12);
      var bad = 0;
      for (var j = 0; j < _n; j++) {
        bad |= ctIsNegative(_q - 1 - t[j]); // 1 if t[j] >= q
      }
      if (bad != 0) {
        throw MlKemException('encapsulation key modulus check failed');
      }
    }
  }

  Uint8List _encrypt(Uint8List ek, Uint8List m, Uint8List r) {
    final rho = Uint8List.sublistView(ek, 384 * k, 384 * k + 32);
    final t = [for (var i = 0; i < k; i++) _decode(ek, 384 * i, 12)];
    final a = _matrix(rho);
    var nonce = 0;
    final y = [for (var i = 0; i < k; i++) _prfCbd(r, nonce++, eta1)];
    final e1 = [for (var i = 0; i < k; i++) _prfCbd(r, nonce++, _eta2)];
    final e2 = _prfCbd(r, nonce, _eta2);
    y.forEach(_ntt);
    final c = Uint8List(ciphertextLength);
    for (var i = 0; i < k; i++) {
      final u = _Poly(_n);
      for (var j = 0; j < k; j++) {
        _mulAcc(u, a[j][i], y[j]);
      }
      _invNtt(u);
      _addTo(u, e1[i]);
      for (var j = 0; j < _n; j++) {
        u[j] = _compress(u[j], du);
      }
      _encode(u, du, c, 32 * du * i);
      u.fillRange(0, _n, 0);
    }
    final v = _Poly(_n);
    for (var j = 0; j < k; j++) {
      _mulAcc(v, t[j], y[j]);
    }
    _invNtt(v);
    _addTo(v, e2);
    final mu = _decode(m, 0, 1);
    for (var j = 0; j < _n; j++) {
      mu[j] = _decompress(mu[j], 1); // secret, but only 0 or 1: a product
    }
    _addTo(v, mu);
    for (var j = 0; j < _n; j++) {
      v[j] = _compress(v[j], dv);
    }
    _encode(v, dv, c, 32 * du * k);
    for (final p in [...y, ...e1, e2, v, mu]) {
      p.fillRange(0, _n, 0);
    }
    return c;
  }

  Uint8List _decrypt(Uint8List dk, Uint8List c) {
    final w = _decode(c, 32 * du * k, dv);
    for (var j = 0; j < _n; j++) {
      w[j] = _decompress(w[j], dv);
    }
    final acc = _Poly(_n);
    for (var i = 0; i < k; i++) {
      final u = _decode(c, 32 * du * i, du);
      for (var j = 0; j < _n; j++) {
        u[j] = _decompress(u[j], du);
      }
      _ntt(u);
      final s = _decode(dk, 384 * i, 12);
      _mulAcc(acc, s, u);
      s.fillRange(0, _n, 0);
    }
    _invNtt(acc);
    for (var j = 0; j < _n; j++) {
      w[j] = _compress(_csub(w[j] - acc[j] + _q), 1);
    }
    final m = Uint8List(32);
    _encode(w, 1, m, 0);
    w.fillRange(0, _n, 0);
    acc.fillRange(0, _n, 0);
    return m;
  }

  /// ML-KEM.Encaps: a ciphertext for [encapsulationKey] and the shared
  /// secret (32 bytes). The key is checked first (FIPS 203, 7.2).
  (Uint8List ciphertext, Uint8List sharedSecret) encapsulate(
    Uint8List encapsulationKey, {
    RandomBytes? random,
  }) {
    final m = (random ?? OsRandom.instance).nextBytes(32);
    final r = encapsulateDeterministic(encapsulationKey, m);
    m.fillRange(0, 32, 0);
    return r;
  }

  /// ML-KEM.Encaps_internal with a given 32-byte [m] (for test vectors and
  /// protocols that derive m themselves).
  (Uint8List, Uint8List) encapsulateDeterministic(
    Uint8List encapsulationKey,
    Uint8List m,
  ) {
    checkEncapsulationKey(encapsulationKey);
    if (m.length != 32) throw MlKemException('m must be 32 bytes');
    final g = _sha3(512, [
      m,
      _sha3(256, [encapsulationKey]),
    ]);
    final key = Uint8List.fromList(Uint8List.sublistView(g, 0, 32));
    final c = _encrypt(encapsulationKey, m, Uint8List.sublistView(g, 32, 64));
    g.fillRange(0, 64, 0);
    return (c, key);
  }

  /// ML-KEM.Decaps. With a valid key, a wrong ciphertext gives a
  /// pseudorandom key (implicit rejection), never an error; wrong lengths
  /// and a decapsulation key that fails the hash check throw
  /// [MlKemException].
  Uint8List decapsulate(Uint8List decapsulationKey, Uint8List ciphertext) {
    final dk = decapsulationKey;
    if (dk.length != decapsulationKeyLength) {
      throw MlKemException(
        'decapsulation key must be '
        '$decapsulationKeyLength bytes',
      );
    }
    if (ciphertext.length != ciphertextLength) {
      throw MlKemException('ciphertext must be $ciphertextLength bytes');
    }
    final ek = Uint8List.sublistView(dk, 384 * k, 768 * k + 32);
    final h = Uint8List.sublistView(dk, 768 * k + 32, 768 * k + 64);
    final z = Uint8List.sublistView(dk, 768 * k + 64, 768 * k + 96);
    final hh = _sha3(256, [ek]);
    var hd = 0;
    for (var i = 0; i < 32; i++) {
      hd |= hh[i] ^ h[i];
    }
    if (hd != 0) throw MlKemException('decapsulation key hash check failed');
    final m = _decrypt(dk, ciphertext);
    final g = _sha3(512, [m, h]);
    final kBar = _shake(256, [z, ciphertext], 32);
    final c2 = _encrypt(ek, m, Uint8List.sublistView(g, 32, 64));
    var diff = 0;
    for (var i = 0; i < ciphertext.length; i++) {
      diff |= c2[i] ^ ciphertext[i];
    }
    // ok = 1 if equal: diff - 1 is negative only for diff == 0.
    final ok = ctIsNegative(diff - 1);
    final out = Uint8List(32);
    for (var i = 0; i < 32; i++) {
      out[i] = kBar[i] ^ ((g[i] ^ kBar[i]) & -ok);
    }
    m.fillRange(0, 32, 0);
    g.fillRange(0, 64, 0);
    kBar.fillRange(0, 32, 0);
    return out;
  }

  /// Checks an expanded decapsulation key imported without its seed: the
  /// hash check of FIPS 203 (7.3) and a pairwise consistency test (an
  /// encapsulation to the embedded key must decapsulate to the same
  /// secret). Throws [MlKemException] if the key is inconsistent.
  void checkDecapsulationKey(Uint8List decapsulationKey) {
    final ek = encapsulationKeyOf(decapsulationKey);
    final m = Uint8List(32)..fillRange(0, 32, 0x5a);
    final (c, k1) = encapsulateDeterministic(ek, m);
    final k2 = decapsulate(decapsulationKey, c); // includes the hash check
    var d = 0;
    for (var i = 0; i < 32; i++) {
      d |= k1[i] ^ k2[i];
    }
    if (d != 0) throw MlKemException('pairwise consistency check failed');
  }

  /// The encapsulation key inside an expanded decapsulation key.
  Uint8List encapsulationKeyOf(Uint8List decapsulationKey) {
    if (decapsulationKey.length != decapsulationKeyLength) {
      throw MlKemException(
        'decapsulation key must be '
        '$decapsulationKeyLength bytes',
      );
    }
    return Uint8List.fromList(
      Uint8List.sublistView(decapsulationKey, 384 * k, 768 * k + 32),
    );
  }
}
