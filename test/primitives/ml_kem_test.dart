// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// ML-KEM-512/768/1024 (FIPS 203) against Wycheproof: key generation from
/// seeds (official round seeds), encapsulation with given m (including
/// the modulus check), decapsulation with expanded keys (lengths, invalid
/// keys, implicit rejection incl. "strcmp" cases), and combined tests.
library test.primitives.ml_kem_test;

import 'dart:typed_data';

import 'package:castellum/primitives.dart';
import 'package:test/test.dart';

import '../wycheproof/data/mlkem_1024_encaps_vectors.dart';
import '../wycheproof/data/mlkem_1024_keygen_seed_vectors.dart';
import '../wycheproof/data/mlkem_1024_semi_expanded_decaps_vectors.dart';
import '../wycheproof/data/mlkem_1024_vectors.dart';
import '../wycheproof/data/mlkem_512_encaps_vectors.dart';
import '../wycheproof/data/mlkem_512_keygen_seed_vectors.dart';
import '../wycheproof/data/mlkem_512_semi_expanded_decaps_vectors.dart';
import '../wycheproof/data/mlkem_512_vectors.dart';
import '../wycheproof/data/mlkem_768_encaps_vectors.dart';
import '../wycheproof/data/mlkem_768_keygen_seed_vectors.dart';
import '../wycheproof/data/mlkem_768_semi_expanded_decaps_vectors.dart';
import '../wycheproof/data/mlkem_768_vectors.dart';

import 'package:castellum_test_vectors/wycheproof/src/util.dart';

void main() {
  final sets = [
    (
      MlKem.mlKem512,
      mlkem512TestJson,
      mlkem512KeygenSeedTestJson,
      mlkem512EncapsTestJson,
      mlkem512SemiExpandedDecapsTestJson,
    ),
    (
      MlKem.mlKem768,
      mlkem768TestJson,
      mlkem768KeygenSeedTestJson,
      mlkem768EncapsTestJson,
      mlkem768SemiExpandedDecapsTestJson,
    ),
    (
      MlKem.mlKem1024,
      mlkem1024TestJson,
      mlkem1024KeygenSeedTestJson,
      mlkem1024EncapsTestJson,
      mlkem1024SemiExpandedDecapsTestJson,
    ),
  ];
  for (final (kem, combined, keygen, encaps, decaps) in sets) {
    group(kem.name, () {
      test('sizes', () {
        final (ek, dk) = kem.keyPairFromSeed(Uint8List(64));
        expect(ek.length, kem.encapsulationKeyLength);
        expect(dk.length, kem.decapsulationKeyLength);
        final (c, k) = kem.encapsulate(ek);
        expect(c.length, kem.ciphertextLength);
        expect(kem.decapsulate(dk, c), k);
        expect(kem.encapsulationKeyOf(dk), ek);
      });
      runFile(keygen, (g) => 'keygen from seed', (g, t) {
        final (ek, dk) = kem.keyPairFromSeed(hex(t['seed']));
        if (toHex(ek) != t['ek']) return wrong('ek');
        return toHex(dk) == t['dk'] ? ok : wrong('dk');
      });
      runFile(encaps, (g) => 'encaps with m', (g, t) {
        final (c, k) = kem.encapsulateDeterministic(hex(t['ek']), hex(t['m']));
        if (toHex(c) != t['c']) return wrong('c');
        return toHex(k) == t['K'] ? ok : wrong('K');
      });
      runFile(decaps, (g) => 'decaps (expanded key)', (g, t) {
        final k = kem.decapsulate(hex(t['dk']), hex(t['c']));
        return toHex(k) == t['K'] ? ok : wrong('K ${toHex(k)}');
      });
      runFile(combined, (g) => 'seed, ek check, decaps', (g, t) {
        final (ek, dk) = kem.keyPairFromSeed(hex(t['seed']));
        if (toHex(ek) != t['ek']) return wrong('ek');
        final k = kem.decapsulate(dk, hex(t['c']));
        return toHex(k) == t['K'] ? ok : wrong('K ${toHex(k)}');
      });
    });
  }

  test('round trip, implicit rejection, damaged keys', () {
    final kem = MlKem.mlKem768;
    final (ek, dk) = kem.keyPairFromSeed(kem.generateSeed());
    final (c, k) = kem.encapsulate(ek);
    expect(kem.decapsulate(dk, c), k);
    final bad = Uint8List.fromList(c)..[5] ^= 1;
    final k2 = kem.decapsulate(dk, bad);
    expect(k2, isNot(k));
    expect(kem.decapsulate(dk, bad), k2); // deterministic rejection key
    final dkBad = Uint8List.fromList(dk)
      ..[kem.decapsulationKeyLength - 40] ^= 1;
    expect(() => kem.decapsulate(dkBad, c), throwsA(isA<MlKemException>()));
    final ekBad = Uint8List.fromList(ek)
      ..[0] = 0xff
      ..[1] |= 0x0f;
    expect(() => kem.encapsulate(ekBad), throwsA(isA<MlKemException>()));
    expect(
      () => kem.decapsulate(dk, c.sublist(1)),
      throwsA(isA<MlKemException>()),
    );
  });
}
