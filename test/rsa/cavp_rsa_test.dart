// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// NIST CAVP FIPS 186-3/186-4 RSA vectors (186-3rsatestvectors.zip):
/// RSASSA-PSS signing with the given salt (SigGenPSS, 2048 and 3072 bits,
/// SHA-224 to SHA-512) and verification of valid and altered signatures
/// (SigVerPSS, 1024 to 3072 bits, SHA-1 to SHA-512); RSASSA-PKCS1-v1_5
/// verification (SigGen15 as valid signatures, SigVer15) with SHA-256,
/// SHA-384 and SHA-512, the hashes it is offered with (SHA-1 and SHA-224
/// are refused when the verifier is made); key generation
/// by A.1.3 (n and d from p, q, e) and its known-answer test of prime
/// candidates. Under dart2js a fifth of the signing and candidate cases
/// run unless CASTELLUM_LONG is set.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:castellum/src/foundation/os_random.dart';
import 'package:castellum/src/hash/hash.dart';
import 'package:castellum/src/hash/sha1.dart';
import 'package:castellum/src/hash/sha256.dart';
import 'package:castellum/src/hash/sha3.dart';
import 'package:castellum/src/hash/sha512.dart';
import 'package:castellum/src/rsa/rsa.dart';
import 'package:castellum/src/rsa/schemes.dart';
import 'package:castellum_test_vectors/long_tests.dart';
import 'package:test/test.dart';

import 'data/cavp_rsa.dart';

const _dart2js = identical(1, 1.0);
final _all = !_dart2js || longTests;

Uint8List _h(String s) {
  final t = s.length.isOdd ? '0$s' : s;
  return Uint8List.fromList([
    for (var i = 0; i < t.length; i += 2)
      int.parse(t.substring(i, i + 2), radix: 16),
  ]);
}

String _x(List<int> b) =>
    b.map((v) => v.toRadixString(16).padLeft(2, '0')).join();

BigInt _b(String s) => BigInt.parse(s, radix: 16);

Hash _hash(String name) => switch (name) {
  'SHA1' => Sha1.sha1,
  'SHA224' => Sha256.sha224,
  'SHA256' => Sha256.sha256,
  'SHA384' => Sha512.sha384,
  'SHA512' => Sha512.sha512,
  _ => throw ArgumentError(name),
};

/// The salt of a SigGenPSS case, handed out as the "random" bytes.
final class _FixedSalt implements RandomBytes {
  final Uint8List salt;
  _FixedSalt(this.salt);
  @override
  Uint8List nextBytes(int length) {
    if (length != salt.length) throw StateError('salt length $length');
    return Uint8List.fromList(salt);
  }
}

/// p and q from n, e, d (SP 800-56B Rev. 2, appendix C.2): CAVP gives
/// only n, e, d for signing, the private operation here uses CRT.
(BigInt, BigInt) _factor(BigInt n, BigInt e, BigInt d) {
  final k = d * e - BigInt.one;
  var t = 0;
  var r = k;
  while (r.isEven) {
    r >>= 1;
    t++;
  }
  for (var g = BigInt.two; g < BigInt.from(1000); g += BigInt.one) {
    var y = g.modPow(r, n);
    if (y == BigInt.one || y == n - BigInt.one) continue;
    for (var i = 1; i < t; i++) {
      final x = y.modPow(BigInt.two, n);
      if (x == BigInt.one) {
        final p = (y - BigInt.one).gcd(n);
        return (p, n ~/ p);
      }
      if (x == n - BigInt.one) break;
      y = x;
    }
  }
  throw StateError('n not factored');
}

const _pkcs1Hashes = {'SHA256', 'SHA384', 'SHA512'};

bool _verifies(bool Function(RsaPublicKey) f, String n, String e) {
  final RsaPublicKey key;
  try {
    key = RsaPublicKey(_b(n), _b(e));
  } on RsaException {
    return false; // an altered e that is not a valid exponent
  }
  return f(key);
}

void main() {
  final data = jsonDecode(cavpRsaJson) as Map<String, dynamic>;
  List<Map<String, dynamic>> list(String k) =>
      (data[k] as List).cast<Map<String, dynamic>>();

  test('SigGenPSS: our signature with the given salt = NIST', () {
    final cases = list('sigGenPss');
    expect(cases, hasLength(80));
    final keys = <String, RsaPrivateKey>{};
    var run = 0;
    for (var i = 0; i < cases.length; i++) {
      if (!_all && i % 5 != 0) continue;
      final c = cases[i];
      final key = keys.putIfAbsent(c['n'] as String, () {
        final n = _b(c['n'] as String), e = _b(c['e'] as String);
        final (p, q) = _factor(n, e, _b(c['d'] as String));
        return RsaPrivateKey.fromPrimes(p, q, e);
      });
      final salt = _h(c['SaltVal'] as String);
      final pss = RsaPss(_hash(c['SHAAlg'] as String), saltLength: salt.length);
      final msg = _h(c['Msg'] as String);
      final s = pss.sign(key, msg, random: _FixedSalt(salt));
      expect(_x(s), c['S'], reason: 'case $i');
      expect(pss.verify(key.publicKey, msg, s), isTrue);
      run++;
    }
    expect(run, _all ? 80 : 16);
  });

  test('SigVerPSS: valid and altered signatures', () {
    final cases = list('sigVerPss');
    expect(cases, hasLength(270));
    var pass = 0;
    for (var i = 0; i < cases.length; i++) {
      final c = cases[i];
      final salt = c['SaltVal'] as String;
      final pss = RsaPss(
        _hash(c['SHAAlg'] as String),
        saltLength: salt == '00' ? 0 : _h(salt).length,
      );
      final ok = _verifies(
        (k) => pss.verify(k, _h(c['Msg'] as String), _h(c['S'] as String)),
        c['n'] as String,
        c['e'] as String,
      );
      expect(ok, c['Result'] == 'P', reason: 'case $i');
      if (ok) pass++;
    }
    expect(pass, 45);
  });

  test('SigGen15: NIST signatures verify', () {
    final cases = list('sigGen15');
    expect(cases, hasLength(80));
    var run = 0;
    for (var i = 0; i < cases.length; i++) {
      final c = cases[i];
      if (!_pkcs1Hashes.contains(c['SHAAlg'])) continue;
      run++;
      final v = RsaPkcs1v15Verifier(_hash(c['SHAAlg'] as String));
      final msg = _h(c['Msg'] as String), s = _h(c['S'] as String);
      final key = RsaPublicKey(_b(c['n'] as String), _b(c['e'] as String));
      expect(v.verify(key, msg, s), isTrue, reason: 'case $i');
      final bad = Uint8List.fromList(msg)..[0] ^= 1;
      expect(v.verify(key, bad, s), isFalse, reason: 'case $i altered');
    }
    expect(run, 60);
    expect(() => RsaPkcs1v15Verifier(Sha1.sha1), throwsArgumentError);
    expect(() => RsaPkcs1v15Verifier(Sha256.sha224), throwsArgumentError);
    // SHA3-256 has the length of SHA-256 but not its DigestInfo
    expect(() => RsaPkcs1v15Verifier(Sha3.sha3_256), throwsArgumentError);
  });

  test('SigVer15: valid and altered signatures', () {
    final cases = list('sigVer15');
    expect(cases, hasLength(270));
    var pass = 0, run = 0;
    for (var i = 0; i < cases.length; i++) {
      final c = cases[i];
      if (!_pkcs1Hashes.contains(c['SHAAlg'])) continue;
      run++;
      final v = RsaPkcs1v15Verifier(_hash(c['SHAAlg'] as String));
      final ok = _verifies(
        (k) => v.verify(k, _h(c['Msg'] as String), _h(c['S'] as String)),
        c['n'] as String,
        c['e'] as String,
      );
      expect(ok, c['Result'] == 'P', reason: 'case $i');
      if (ok) pass++;
    }
    expect(run, 162);
    expect(pass, 27);
  });

  test('KeyGen A.1.3: n and d from p, q, e = NIST', () {
    final cases = list('keyGen');
    expect(cases, hasLength(40));
    for (var i = 0; i < cases.length; i++) {
      final c = cases[i];
      final key = RsaPrivateKey.fromPrimes(
        _b(c['p'] as String),
        _b(c['q'] as String),
        _b(c['e'] as String),
      );
      expect(key.n, _b(c['n'] as String), reason: 'case $i');
      expect(key.d, _b(c['d'] as String), reason: 'case $i');
      expect(key.bits, int.parse(c['mod'] as String));
    }
  });

  test('KeyGen A.1.3 KAT: prime candidates accepted and refused as NIST', () {
    final cases = list('primeKat');
    expect(cases, hasLength(186));
    var run = 0;
    for (var i = 0; i < cases.length; i++) {
      if (!_all && i % 5 != 0) continue;
      final c = cases[i];
      final half = int.parse(c['mod'] as String) ~/ 2;
      final e = _b(c['e'] as String);
      final p = _b(c['prandom'] as String);
      final q = _b(c['qrandom'] as String);
      final pOk = rsaPrimeCandidateForTest(p, half, e);
      if (q == BigInt.zero) {
        // NIST stopped at p (steps 4.4–4.7): p refused
        expect(pOk, isFalse, reason: 'case $i p');
      } else {
        expect(pOk, isTrue, reason: 'case $i p');
        expect(
          rsaPrimeCandidateForTest(q, half, e, p),
          c['Result'] == 'P',
          reason: 'case $i q',
        );
      }
      run++;
    }
    expect(run, _all ? 186 : 38);
  });
}
