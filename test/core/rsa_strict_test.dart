// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// RSA inputs must be exactly k bytes (RFC 8017: 7.1.2, 7.2.2, 8.1.2 and
/// 8.2.2, step 1): k + 1 bytes with a leading zero, or anything shorter,
/// would give one signature several accepted encodings. Keys: the RSA-2048
/// key of the RFC 10073 vectors.
library test.core.rsa_strict_test;

import 'dart:convert';
import 'dart:typed_data';

import 'package:castellum/core.dart';
import 'package:test/test.dart';

import 'package:castellum_test_vectors/primitives/data/composite_vectors.dart';

Uint8List _cat(List<List<int>> parts) =>
    Uint8List.fromList([for (final p in parts) ...p]);

void main() {
  final data = jsonDecode(compositeVectorsJson) as Map<String, dynamic>;
  final t = (data['tests'] as List).cast<Map<String, dynamic>>().firstWhere(
    (t) => t['tcId'] == 'id-MLDSA44-RSA2048-PSS-SHA256',
  );
  final sk = base64.decode(t['sk'] as String).sublist(32);
  final pk = base64.decode(t['pk'] as String).sublist(1312);
  final m = Uint8List.fromList(utf8.encode('message'));
  final crypto = Crypto(policy: const Policy.compatibility());

  test('RSA-PSS: only a k-byte signature verifies', () async {
    final a = crypto.signature('RSA-PSS-SHA256');
    final pub = PublicKey(a.info, pk);
    final sig = await a.sign(PrivateKey(a.info, sk), m);
    expect(sig.length, 256);
    expect(await a.verify(pub, m, sig), isTrue);
    for (final e in {
      'leading zero': _cat([
        [0],
        sig,
      ]),
      'two leading zeros': _cat([
        [0, 0],
        sig,
      ]),
      'trailing zero': _cat([
        sig,
        [0],
      ]),
      'first byte dropped': sig.sublist(1),
      'empty': Uint8List(0),
    }.entries) {
      expect(await a.verify(pub, m, e.value), isFalse, reason: e.key);
    }
  });

  test('RSA-OAEP: only a k-byte ciphertext decrypts', () async {
    final a = crypto.publicKeyEncryption('RSA-OAEP-SHA256');
    final ct = await a.encrypt(PublicKey(a.info, pk), m);
    final key = PrivateKey(a.info, sk);
    expect(await a.decrypt(key, ct), m);
    for (final e in {
      'leading zero': _cat([
        [0],
        ct,
      ]),
      'first byte dropped': ct.sublist(1),
      'trailing zero': _cat([
        ct,
        [0],
      ]),
    }.entries) {
      await expectLater(
        a.decrypt(key, e.value),
        throwsA(isA<DecryptionFailed>()),
        reason: e.key,
      );
    }
  });
}
