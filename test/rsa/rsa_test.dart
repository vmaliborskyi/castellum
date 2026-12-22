// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// RSA of lib/src/rsa: Wycheproof RSAES-OAEP decryption (every file with
/// SHA-1, SHA-2 and MGF1 variants, 2048 to 4096 bits and the misc file),
/// RSASSA-PSS verification (salt lengths 0 to 64, the misc file) and
/// RSASSA-PKCS1-v1_5 verification (2048 to 8192 bits, SHA-256/384/512);
/// our own signatures and ciphertexts; PKCS #1 keys; key generation;
/// refused keys and inputs.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:castellum/src/foundation/os_random.dart';
import 'package:castellum/src/hash/hash.dart';
import 'package:castellum/src/hash/sha1.dart';
import 'package:castellum/src/hash/sha256.dart';
import 'package:castellum/src/hash/sha512.dart';
import 'package:castellum/src/keys/der.dart';
import 'package:castellum/src/keys/rsa_keys.dart';
import 'package:castellum/src/rsa/rsa.dart';
import 'package:castellum/src/rsa/schemes.dart';
import 'package:castellum_test_vectors/long_tests.dart';
import 'package:test/test.dart';

import 'data/wycheproof_files.dart';

const _dart2js = identical(1, 1.0);
final _long = longTests;

Uint8List _h(String s) {
  final t = s.length.isOdd ? '0$s' : s;
  return Uint8List.fromList([
    for (var i = 0; i < t.length; i += 2)
      int.parse(t.substring(i, i + 2), radix: 16),
  ]);
}

BigInt _b(String s) => BigInt.parse(s, radix: 16);

Hash? _hash(String name) => switch (name) {
  'SHA-1' => Sha1.sha1,
  'SHA-224' => Sha256.sha224,
  'SHA-256' => Sha256.sha256,
  'SHA-384' => Sha512.sha384,
  'SHA-512' => Sha512.sha512,
  _ => null,
};

List<Map<String, dynamic>> _groups(String json) =>
    ((jsonDecode(json) as Map<String, dynamic>)['testGroups'] as List)
        .cast<Map<String, dynamic>>();

void main() {
  group('Wycheproof RSAES-OAEP', () {
    for (final (name, json) in oaepFiles) {
      test(name, () {
        var n = 0;
        for (final g in _groups(json)) {
          final h = _hash(g['sha'] as String);
          final mh = _hash(g['mgfSha'] as String);
          if (h == null || mh == null) continue;
          // 8192-bit keys take seconds per decryption: CASTELLUM_LONG only.
          if ((g['keySize'] as int) > 4096 && !_long) continue;
          final k = g['privateKey'] as Map<String, dynamic>;
          final key = RsaPrivateKey(
            n: _b(k['modulus'] as String),
            e: _b(k['publicExponent'] as String),
            d: _b(k['privateExponent'] as String),
            p: _b(k['prime1'] as String),
            q: _b(k['prime2'] as String),
            dp: _b(k['exponent1'] as String),
            dq: _b(k['exponent2'] as String),
            qinv: _b(k['coefficient'] as String),
          );
          final oaep = RsaOaep(h, mgfHash: mh);
          for (final t in (g['tests'] as List).cast<Map<String, dynamic>>()) {
            Uint8List? m;
            try {
              m = oaep.decrypt(
                key,
                _h(t['ct'] as String),
                label: _h(t['label'] as String),
              );
            } on RsaException {
              m = null;
            }
            final why = '${t['tcId']} ${t['comment']}';
            if (t['result'] == 'invalid') {
              expect(m, isNull, reason: why);
            } else {
              // valid and acceptable (small keys, weak hashes) decrypt
              expect(m, _h(t['msg'] as String), reason: why);
            }
            n++;
          }
          // and our own encryption decrypts
          if (key.length < 2 * h.outputLength + 2 + 9) continue;
          final msg = utf8.encode('Castellum');
          final c = oaep.encrypt(key.publicKey, msg, label: [1, 2]);
          expect(oaep.decrypt(key, c, label: [1, 2]), msg);
          expect(
            () => oaep.decrypt(key, c, label: [1]),
            throwsA(isA<RsaException>()),
          );
        }
        expect(n, greaterThan(0));
      }, skip: _dart2js && name.contains('4096') ? 'slow' : null);
    }
  });

  group('Wycheproof RSASSA-PSS', () {
    for (final (name, json) in pssFiles) {
      test(name, () {
        var n = 0;
        for (final g in _groups(json)) {
          final h = _hash(g['sha'] as String);
          final mh = _hash(g['mgfSha'] as String);
          if (h == null || mh == null) continue;
          final key = rsaPublicKeyFromPkcs1(_h(g['publicKeyAsn'] as String));
          final pss = RsaPss(h, mgfHash: mh, saltLength: g['sLen'] as int);
          for (final t in (g['tests'] as List).cast<Map<String, dynamic>>()) {
            final ok = pss.verify(
              key,
              _h(t['msg'] as String),
              _h(t['sig'] as String),
            );
            final why = '${t['tcId']} ${t['comment']}';
            if (t['result'] == 'valid') expect(ok, isTrue, reason: why);
            if (t['result'] == 'invalid') expect(ok, isFalse, reason: why);
            n++;
          }
        }
        expect(n, greaterThan(0));
      });
    }
  });

  group('Wycheproof RSASSA-PKCS1-v1_5 verification', () {
    for (final (name, json) in pkcs1SignatureFiles) {
      test(name, () {
        var n = 0;
        for (final g in _groups(json)) {
          final h = _hash(g['sha'] as String)!;
          final key = rsaPublicKeyFromPkcs1(_h(g['publicKeyAsn'] as String));
          final v = RsaPkcs1v15Verifier(h);
          for (final t in (g['tests'] as List).cast<Map<String, dynamic>>()) {
            final ok = v.verify(
              key,
              _h(t['msg'] as String),
              _h(t['sig'] as String),
            );
            final why = '${t['tcId']} ${t['comment']} ${t['flags']}';
            if (t['result'] == 'valid') expect(ok, isTrue, reason: why);
            if (t['result'] == 'invalid') expect(ok, isFalse, reason: why);
            n++;
          }
        }
        expect(n, greaterThan(0));
      }, skip: _dart2js && name.contains('8192') ? 'slow' : null);
    }
  });

  group('keys and our own signatures', () {
    late RsaPrivateKey key;
    setUpAll(() => key = generateRsaKey(2048));

    test('generated key: FIPS 186-5 A.1.3 conditions, PKCS #1 round trip', () {
      expect(key.bits, 2048);
      expect(key.e, BigInt.from(65537));
      expect(key.p.bitLength, 1024);
      expect(key.q.bitLength, 1024);
      expect((key.p - key.q).abs() > BigInt.one << (1024 - 100), isTrue);
      expect(key.d.bitLength > 1024, isTrue);
      final der = rsaPrivateKeyToPkcs1(key);
      final back = rsaPrivateKeyFromPkcs1(der);
      expect(back.n, key.n);
      expect(rsaPrivateKeyToPkcs1(back), der);
      expect(
        rsaPublicKeyFromPkcs1(rsaPublicKeyToPkcs1(key.publicKey)),
        key.publicKey,
      );
    });

    test('PSS: sign and verify, changed message or signature refused', () {
      for (final h in [Sha256.sha256, Sha512.sha384, Sha512.sha512]) {
        final pss = RsaPss(h);
        final m = utf8.encode('message');
        final s = pss.sign(key, m);
        expect(s, hasLength(256));
        expect(pss.verify(key.publicKey, m, s), isTrue);
        expect(pss.sign(key, m), isNot(s)); // random salt
        expect(pss.verify(key.publicKey, utf8.encode('messagE'), s), isFalse);
        final bad = Uint8List.fromList(s)..[100] ^= 4;
        expect(pss.verify(key.publicKey, m, bad), isFalse);
        expect(pss.verify(key.publicKey, m, [0, ...s]), isFalse);
        expect(pss.verify(key.publicKey, m, s.sublist(1)), isFalse);
      }
    });

    test('private operation refuses inputs >= n or of another length', () {
      final nBytes = Der.integer(key.n); // contains n with a leading 0
      final n = nBytes.sublist(nBytes.length - 256);
      expect(() => key.privateOp(n), throwsA(isA<RsaException>()));
      expect(() => key.privateOp(Uint8List(255)), throwsA(isA<RsaException>()));
      expect(key.publicKey.publicOp(n), isNull);
      // x^e^d = x
      final x = OsRandom.instance.nextBytes(256)..[0] = 0;
      expect(key.publicKey.publicOp(key.privateOp(x)), x);
    });

    test('inconsistent keys are refused', () {
      final k = key;
      RsaPrivateKey make({BigInt? dp, BigInt? qinv, BigInt? d, BigInt? n}) =>
          RsaPrivateKey(
            n: n ?? k.n,
            e: k.e,
            d: d ?? k.d,
            p: k.p,
            q: k.q,
            dp: dp ?? k.dp,
            dq: k.dq,
            qinv: qinv ?? k.qinv,
          );
      for (final bad in <RsaPrivateKey Function()>[
        () => make(dp: k.dp + BigInt.one),
        () => make(qinv: k.qinv + BigInt.one),
        () => make(d: k.d + BigInt.two),
        () => make(n: k.n + BigInt.two),
      ]) {
        expect(bad, throwsA(isA<RsaException>()));
      }
      expect(
        () => rsaPrivateKeyFromPkcs1(
          Der.sequence([
            Der.smallInteger(1),
            for (final v in [k.n, k.e, k.d, k.p, k.q, k.dp, k.dq, k.qinv])
              Der.integer(v),
          ]),
        ),
        throwsA(isA<KeyEncodingException>()),
      );
    });
  });
}
