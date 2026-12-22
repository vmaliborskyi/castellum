// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// ChaCha20, Poly1305, ChaCha20-Poly1305 and XChaCha20-Poly1305 of
/// lib/src/cipher: RFC 8439 examples and Wycheproof.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:castellum/src/cipher/aead.dart';
import 'package:castellum/src/cipher/chacha20.dart';
import 'package:castellum/src/cipher/poly1305.dart';
import 'package:castellum_test_vectors/wycheproof/data/chacha20_poly1305_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/xchacha20_poly1305_vectors.dart';
import 'package:test/test.dart';

const _dart2js = identical(1, 1.0);

Uint8List _h(String s) => Uint8List.fromList([
  for (var i = 0; i < s.length; i += 2)
    int.parse(s.substring(i, i + 2), radix: 16),
]);
String _x(List<int> b) =>
    b.map((v) => v.toRadixString(16).padLeft(2, '0')).join();

void main() {
  test('Poly1305: RFC 8439, 2.5.2', () {
    final key = _h(
      '85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b',
    );
    final msg = ascii.encode('Cryptographic Forum Research Group');
    expect(_x(poly1305(key, msg)), 'a8061dc1305136c6c22b8baf0c0127a9');
    for (final wide in [false, if (!_dart2js) true]) {
      final p = Poly1305.withLimbs(key, wide: wide)..add(msg);
      expect(_x(p.close()), 'a8061dc1305136c6c22b8baf0c0127a9');
    }
  });

  test('ChaCha20 block: RFC 8439, 2.3.2', () {
    final key = Uint8List.fromList(List.generate(32, (i) => i));
    final nonce = _h('000000090000004a00000000');
    expect(
      _x(chacha20Block(key, 1, nonce)),
      '10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e'
      'd2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e',
    );
  });

  test('HChaCha20: draft-irtf-cfrg-xchacha-03, 2.2.1', () {
    final key = Uint8List.fromList(List.generate(32, (i) => i));
    expect(
      _x(hChaCha20(key, _h('000000090000004a0000000031415927'))),
      '82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc',
    );
  });

  for (final (name, json, seal, open) in [
    (
      'ChaCha20-Poly1305',
      chacha20Poly1305TestJson,
      chacha20Poly1305Seal,
      chacha20Poly1305Open,
    ),
    (
      'XChaCha20-Poly1305',
      xchacha20Poly1305TestJson,
      xchacha20Poly1305Seal,
      xchacha20Poly1305Open,
    ),
  ]) {
    test('$name: Wycheproof', () {
      final d = jsonDecode(json) as Map<String, dynamic>;
      var n = 0;
      for (final g in (d['testGroups'] as List).cast<Map<String, dynamic>>()) {
        for (final t in (g['tests'] as List).cast<Map<String, dynamic>>()) {
          final key = _h(t['key'] as String), iv = _h(t['iv'] as String);
          final aad = _h(t['aad'] as String), msg = _h(t['msg'] as String);
          final sealed = _h('${t['ct']}${t['tag']}');
          final valid = t['result'] != 'invalid';
          final badShape =
              key.length != 32 || iv.length != (name.startsWith('X') ? 24 : 12);
          if (badShape) {
            expect(() => seal(key, iv, msg, aad: aad), throwsArgumentError);
            n++;
            continue;
          }
          if (valid) {
            expect(
              _x(seal(key, iv, msg, aad: aad)),
              _x(sealed),
              reason: '${t['tcId']}',
            );
            expect(_x(open(key, iv, sealed, aad: aad)), _x(msg));
          } else {
            expect(
              () => open(key, iv, sealed, aad: aad),
              throwsA(isA<AuthenticationFailed>()),
              reason: '${t['tcId']} ${t['comment']}',
            );
          }
          n++;
        }
      }
      expect(n, greaterThan(100));
    });
  }

  test('ChaCha20 refuses a counter that would wrap', () {
    expect(
      () => chacha20Xor(
        Uint8List(32),
        Uint8List(12),
        Uint8List(65),
        counter: 0xffffffff,
      ),
      throwsArgumentError,
    );
    expect(
      chacha20Xor(
        Uint8List(32),
        Uint8List(12),
        Uint8List(64),
        counter: 0xffffffff,
      ).length,
      64,
    );
  });
}
