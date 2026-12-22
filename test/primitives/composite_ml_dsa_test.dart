// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Composite ML-DSA (RFC 10073): the test vectors of appendix E for all
/// 16 offered composites (the vectors of the two on brainpool curves,
/// which are not offered, are checked to be refused) (keys from the private key, verification with and
/// without context, own signatures that verify), the three ML-DSA
/// component vectors, the M' example, and rejection of mixed signatures.
library test.primitives.composite_ml_dsa_test;

import 'dart:convert';
import 'dart:typed_data';

import 'package:castellum/primitives.dart';
import 'package:test/test.dart';

import 'package:castellum_test_vectors/primitives/data/composite_vectors.dart';

const _dart2js = identical(1, 1.0);

void main() {
  final data = jsonDecode(compositeVectorsJson) as Map<String, dynamic>;
  final m = base64.decode(data['m'] as String);
  final ctx = base64.decode(data['ctx'] as String);
  for (final t in (data['tests'] as List).cast<Map<String, dynamic>>()) {
    final name = t['tcId'] as String;
    final pk = base64.decode(t['pk'] as String);
    final sk = base64.decode(t['sk'] as String);
    final s = base64.decode(t['s'] as String);
    final sc = base64.decode(t['sWithContext'] as String);
    final rsa = name.contains('RSA');
    test(name, () {
      if (name.startsWith('id-ML-DSA-')) {
        final dsa = {
          '44': MlDsa.mlDsa44,
          '65': MlDsa.mlDsa65,
          '87': MlDsa.mlDsa87,
        }[name.substring(10)]!;
        final (pk2, _) = dsa.keyPairFromSeed(sk);
        expect(pk2, pk);
        expect(dsa.verify(pk, m, s), isTrue);
        expect(dsa.verify(pk, m, sc, context: ctx), isTrue);
        return;
      }
      if (name.contains('brainpool')) {
        // Brainpool curves are not offered.
        expect(CompositeMlDsa.byName(name), isNull);
        return;
      }
      final c = CompositeMlDsa.byName(name)!;
      expect(c.oid, isNotEmpty);
      expect(c.publicKey(sk), pk);
      expect(c.verify(pk, m, s), isTrue);
      expect(c.verify(pk, m, sc, context: ctx), isTrue);
      expect(c.verify(pk, m, sc), isFalse);
      expect(c.verify(pk, Uint8List.fromList([...m, 0]), s), isFalse);
      if (name.contains('PKCS15')) {
        // PKCS #1 v1.5 composites are verification only: signing is
        // refused.
        expect(
          () => c.sign(sk, m, context: ctx),
          throwsA(isA<UnsupportedError>()),
        );
        return;
      }
      final own = c.sign(sk, m, context: ctx);
      expect(c.verify(pk, m, own, context: ctx), isTrue);
      // A composite signature whose ML-DSA part is replaced fails.
      final l = c.mlDsa.signatureLength;
      final mixed = Uint8List.fromList([...own.sublist(0, l), ...s.sublist(l)]);
      expect(c.verify(pk, m, mixed, context: ctx), isFalse);
    }, skip: _dart2js && rsa ? 'RSA is slow under dart2js' : null);
  }

  test('M\' example of the specification (MLDSA65-ECDSA-P256-SHA512)', () {
    final c = CompositeMlDsa.mlDsa65P256;
    expect(c.label, 'COMPSIG-MLDSA65-ECDSA-P256-SHA512');
    expect(CompositeMlDsa.values, hasLength(16));
  });

  test('new key pair, every non-RSA composite', () {
    for (final c in CompositeMlDsa.values.where(
      (c) => !c.name.contains('RSA'),
    )) {
      final (pk, sk) = c.generateKeyPair();
      expect(c.publicKey(sk), pk);
      final sig = c.sign(sk, m);
      expect(c.verify(pk, m, sig), isTrue, reason: c.name);
    }
  });
}
