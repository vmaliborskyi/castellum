// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// A composite (hybrid) signature is valid only when every component is
/// present and valid (RFC 10073 section 4.3). This is the class of
/// CVE-2026-5588 in bc-java, where CompositeVerifier accepted an empty
/// sequence of signatures: the hybrid then protects no better than its
/// weakest part, or not at all. Every malformed form must be rejected, the
/// same way, in the primitive and in safe.dart.
library test.primitives.composite_negative_test;

import 'dart:typed_data';

import 'package:castellum/primitives.dart';
import 'package:castellum/safe.dart';
import 'package:test/test.dart';

Uint8List _b(String s) => Uint8List.fromList(s.codeUnits);

void main() {
  final m = _b('message');
  for (final c in [
    CompositeMlDsa.mlDsa65Ed25519,
    CompositeMlDsa.mlDsa87Ed448,
    CompositeMlDsa.mlDsa87P384,
    CompositeMlDsa.mlDsa44P256,
    CompositeMlDsa.mlDsa65P256,
  ]) {
    test('${c.name}: every incomplete or altered signature is rejected', () {
      final (pk, sk) = c.generateKeyPair();
      final sig = c.sign(sk, m);
      expect(c.verify(pk, m, sig), isTrue);
      final sl = c.mlDsa.signatureLength;
      final pl = c.mlDsa.publicKeyLength;
      final (pk2, sk2) = c.generateKeyPair();
      final other = c.sign(sk2, m);
      final cases = <String, Uint8List>{
        'empty': Uint8List(0),
        'ML-DSA part only': sig.sublist(0, sl),
        'traditional part only': sig.sublist(sl),
        'ML-DSA part + one byte': sig.sublist(0, sl + 1),
        'last byte cut': sig.sublist(0, sig.length - 1),
        'extra zero byte': Uint8List.fromList([...sig, 0]),
        'extra bytes copied': Uint8List.fromList([...sig, ...sig.sublist(sl)]),
        'ML-DSA part zeroed': Uint8List.fromList(sig)..fillRange(0, sl, 0),
        'traditional part zeroed': Uint8List.fromList(sig)
          ..fillRange(sl, sig.length, 0),
        'ML-DSA part of another key': Uint8List.fromList([
          ...other.sublist(0, sl),
          ...sig.sublist(sl),
        ]),
        'traditional part of another key': Uint8List.fromList([
          ...sig.sublist(0, sl),
          ...other.sublist(sl),
        ]),
        'one bit in ML-DSA part': Uint8List.fromList(sig)..[10] ^= 1,
        'one bit in traditional part': Uint8List.fromList(sig)
          ..[sig.length - 2] ^= 1,
        'all zeros': Uint8List(sig.length),
      };
      cases.forEach((name, s) {
        expect(c.verify(pk, m, s), isFalse, reason: name);
      });
      // Public keys with a missing or foreign component.
      final pkCases = <String, Uint8List>{
        'empty key': Uint8List(0),
        'ML-DSA key only': pk.sublist(0, pl),
        'traditional key only': pk.sublist(pl),
        'traditional key of another pair': Uint8List.fromList([
          ...pk.sublist(0, pl),
          ...pk2.sublist(pl),
        ]),
        'ML-DSA key of another pair': Uint8List.fromList([
          ...pk2.sublist(0, pl),
          ...pk.sublist(pl),
        ]),
        'traditional key zeroed': Uint8List.fromList(pk)
          ..fillRange(pl, pk.length, 0),
      };
      pkCases.forEach((name, k) {
        expect(c.verify(k, m, sig), isFalse, reason: name);
      });
      expect(c.verify(pk, _b('messagE'), sig), isFalse, reason: 'message');
      expect(
        c.verify(pk, m, sig, context: _b('x')),
        isFalse,
        reason: 'context',
      );
    });
  }

  test('safe.dart Verifier rejects the same malformed signatures', () async {
    final ks = await KeySetManager.generate(Templates.signature);
    final sig = await (await ks.signer()).sign(m);
    final v = await ks.publicKeySet().verifier();
    await v.verify(sig, m);
    final c = CompositeMlDsa.mlDsa65Ed25519;
    const h = 5; // version + key id
    final sl = c.mlDsa.signatureLength;
    for (final s in [
      sig.sublist(0, h),
      sig.sublist(0, h + sl),
      Uint8List.fromList([...sig.sublist(0, h), ...sig.sublist(h + sl)]),
      sig.sublist(0, sig.length - 1),
      Uint8List.fromList([...sig, 0]),
      Uint8List(0),
    ]) {
      await expectLater(
        v.verify(s, m),
        throwsA(isA<SignatureInvalid>()),
        reason: 'length ${s.length}',
      );
    }
  });
}
