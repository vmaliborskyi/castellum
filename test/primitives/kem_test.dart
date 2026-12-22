// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Hybrid KEMs MLKEM768-P256, MLKEM768-X25519 (X-Wing) and MLKEM1024-P384:
/// all vectors of draft-irtf-cfrg-concrete-hybrid-kems-04 and of the
/// X-Wing draft, round trips, malformed inputs; ML-KEM with seed keys.
library test.primitives.kem_test;

import 'dart:convert';
import 'dart:typed_data';

import 'package:castellum/primitives.dart';
import 'package:test/test.dart';

import 'package:castellum_test_vectors/wycheproof/src/util.dart';

import 'data/hybrid_kem_vectors.dart';

void main() {
  final byName = {
    'MLKEM768-P256': Kem.mlKem768P256,
    'MLKEM768-X25519': Kem.xWing,
    'MLKEM1024-P384': Kem.mlKem1024P384,
  };
  final data = jsonDecode(hybridKemVectorsJson) as Map<String, dynamic>;
  for (final e in data.entries) {
    final kem = byName[e.key]!;
    test('${e.key}: ${(e.value as List).length} draft vectors', () {
      for (final v in (e.value as List).cast<Map<String, dynamic>>()) {
        final seed = hex(v['seed']);
        expect(toHex(kem.publicKey(seed)), v['encapsulation_key']);
        final (ct, ss) = kem.encapsulateDeterministic(
          hex(v['encapsulation_key']),
          hex(v['randomness']),
        );
        expect(toHex(ct), v['ciphertext']);
        expect(toHex(ss), v['shared_secret']);
        expect(toHex(kem.decapsulate(seed, ct)), v['shared_secret']);
      }
    });
  }

  test('X-Wing draft appendix C', () {
    for (final v in (jsonDecode(
      xWingVectorsJson,
    ) as List).cast<Map<String, dynamic>>()) {
      final kem = Kem.xWing;
      expect(toHex(kem.publicKey(hex(v['sk']))), v['pk']);
      final (ct, ss) = kem.encapsulateDeterministic(
        hex(v['pk']),
        hex(v['eseed']),
      );
      expect(toHex(ct), v['ct']);
      expect(toHex(ss), v['ss']);
      expect(toHex(kem.decapsulate(hex(v['sk']), ct)), v['ss']);
    }
  });

  for (final kem in [
    Kem.mlKem512,
    Kem.mlKem768,
    Kem.mlKem1024,
    Kem.xWing,
    Kem.mlKem768P256,
    Kem.mlKem1024P384,
  ]) {
    test('${kem.name}: round trip and malformed inputs', () {
      final sk = kem.generatePrivateKey();
      final pk = kem.publicKey(sk);
      expect(pk.length, kem.encapsulationKeyLength);
      final (ct, ss) = kem.encapsulate(pk);
      expect(ct.length, kem.ciphertextLength);
      expect(kem.decapsulate(sk, ct), ss);
      expect(
        () => kem.decapsulate(sk, ct.sublist(1)),
        throwsA(isA<KemException>()),
      );
      expect(
        () => kem.encapsulate(pk.sublist(1)),
        throwsA(isA<KemException>()),
      );
      if (kem is HybridKem && kem.name.contains('P')) {
        // Traditional part of the ciphertext not on the curve.
        final bad = Uint8List.fromList(ct)..[ct.length - 1] ^= 1;
        expect(() => kem.decapsulate(sk, bad), throwsA(isA<KemException>()));
      }
    });
  }
}
