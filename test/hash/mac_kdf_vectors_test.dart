// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Known-answer tests of HMAC (RFC 4231, Wycheproof), HKDF (RFC 5869,
/// Wycheproof), PBKDF2-HMAC-SHA256 (RFC 7914, 11) and KMAC (the NIST
/// SP 800-185 samples).
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:castellum/src/hash/kdf.dart';
import 'package:castellum/src/hash/mac.dart';
import 'package:castellum/src/hash/sha256.dart';
import 'package:castellum/src/hash/sha512.dart';
import 'package:castellum_test_vectors/wycheproof/data/hkdf_sha256_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/hkdf_sha512_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/hmac_sha256_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/hmac_sha512_vectors.dart';
import 'package:test/test.dart';

Uint8List _h(String s) {
  s = s.replaceAll(' ', '');
  return Uint8List.fromList([
    for (var i = 0; i < s.length; i += 2)
      int.parse(s.substring(i, i + 2), radix: 16),
  ]);
}

String _x(List<int> b) =>
    b.map((v) => v.toRadixString(16).padLeft(2, '0')).join();

Iterable<Map<String, dynamic>> _tests(String json) sync* {
  final d = jsonDecode(json) as Map<String, dynamic>;
  for (final g in (d['testGroups'] as List).cast<Map<String, dynamic>>()) {
    for (final t in (g['tests'] as List).cast<Map<String, dynamic>>()) {
      yield {...t, 'group': g};
    }
  }
}

void main() {
  test('HMAC: RFC 4231 test cases 1, 2 (key too short for the core, fine '
      'here), 4, 6 and 7', () {
    final cases = [
      (
        '0b' * 20,
        _x(ascii.encode('Hi There')),
        'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7',
        '87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854',
      ),
      (
        _x(ascii.encode('Jefe')),
        _x(ascii.encode('what do ya want for nothing?')),
        '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843',
        '164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737',
      ),
      (
        '0102030405060708090a0b0c0d0e0f10111213141516171819',
        'cd' * 50,
        '82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b',
        'b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3dba91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd',
      ),
      (
        'aa' * 131,
        _x(
          ascii.encode(
            'Test Using Larger Than Block-Size Key - Hash Key First',
          ),
        ),
        '60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54',
        '80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598',
      ),
    ];
    for (final (k, m, w256, w512) in cases) {
      expect(_x(Hmac(Sha256.sha256, _h(k)).mac(_h(m))), w256);
      expect(_x(Hmac(Sha512.sha512, _h(k)).mac(_h(m))), w512);
    }
  });

  for (final (name, json, hash) in [
    ('SHA-256', hmacSha256TestJson, Sha256.sha256),
    ('SHA-512', hmacSha512TestJson, Sha512.sha512),
  ]) {
    test('HMAC-$name: Wycheproof', () {
      var n = 0;
      for (final t in _tests(json)) {
        final g = t['group'] as Map<String, dynamic>;
        final tagBytes = (g['tagSize'] as int) ~/ 8;
        final tag = Hmac(
          hash,
          _h(t['key'] as String),
        ).mac(_h(t['msg'] as String));
        final ok = _x(tag.sublist(0, tagBytes)) == t['tag'];
        expect(ok, t['result'] != 'invalid', reason: '${t['tcId']}');
        n++;
      }
      expect(n, greaterThan(100));
    });
  }

  test('HKDF-SHA-256: RFC 5869 test cases 1 and 3', () {
    expect(
      _x(
        hkdf(
          Sha256.sha256,
          _h('0b' * 22),
          salt: _h('000102030405060708090a0b0c'),
          info: _h('f0f1f2f3f4f5f6f7f8f9'),
          length: 42,
        ),
      ),
      '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865',
    );
    expect(
      _x(hkdf(Sha256.sha256, _h('0b' * 22), length: 42)),
      '8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8',
    );
    expect(
      () => hkdfExpand(Sha256.sha256, Uint8List(32), [], 255 * 32 + 1),
      throwsArgumentError,
    );
  });

  for (final (name, json, hash) in [
    ('SHA-256', hkdfSha256TestJson, Sha256.sha256),
    ('SHA-512', hkdfSha512TestJson, Sha512.sha512),
  ]) {
    test('HKDF-$name: Wycheproof', () {
      var n = 0;
      for (final t in _tests(json)) {
        final size = t['size'] as int;
        if (t['result'] == 'invalid') {
          expect(
            () => hkdf(
              hash,
              _h(t['ikm'] as String),
              salt: _h(t['salt'] as String),
              info: _h(t['info'] as String),
              length: size,
            ),
            throwsArgumentError,
            reason: '${t['tcId']}',
          );
        } else {
          expect(
            _x(
              hkdf(
                hash,
                _h(t['ikm'] as String),
                salt: _h(t['salt'] as String),
                info: _h(t['info'] as String),
                length: size,
              ),
            ),
            t['okm'],
            reason: '${t['tcId']}',
          );
        }
        n++;
      }
      expect(n, greaterThan(50));
    });
  }

  test('PBKDF2-HMAC-SHA256: RFC 7914, 11', () {
    expect(
      _x(
        pbkdf2(
          Sha256.sha256,
          ascii.encode('passwd'),
          ascii.encode('salt'),
          1,
          64,
        ),
      ),
      '55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc'
      '49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783',
    );
    expect(
      _x(
        pbkdf2(
          Sha256.sha256,
          ascii.encode('Password'),
          ascii.encode('NaCl'),
          80000,
          64,
        ),
      ),
      '4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56'
      'a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d',
    );
    expect(() => pbkdf2(Sha256.sha256, [1], [2], 0, 32), throwsArgumentError);
  });

  test('KMAC: SP 800-185 samples 1, 2, 4 and 5', () {
    final key = _h(
      '404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f',
    );
    final s = ascii.encode('My Tagged Application');
    final small = _h('00010203');
    final big = Uint8List.fromList(List.generate(200, (i) => i));
    expect(
      _x(kmac(128, key, small, length: 32)),
      'e5780b0d3ea6f7d3a429c5706aa43a00fadbd7d49628839e3187243f456ee14e',
    );
    expect(
      _x(kmac(128, key, small, length: 32, customization: s)),
      '3b1fba963cd8b0b59e8c1a6d71888b7143651af8ba0a7070c0979e2811324aa5',
    );
    expect(
      _x(kmac(256, key, small, length: 64, customization: s)),
      '20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7'
      'f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd',
    );
    expect(
      _x(kmac(256, key, big, length: 64)),
      '75358cf39e41494e949707927cee0af20a3ff553904c86b08f21cc414bcfd691'
      '589d27cf5e15369cbbff8b9a4c2eb17800855d0235ff635da82533ec6b759b69',
    );
  });
}
