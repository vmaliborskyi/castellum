// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// ML-DSA-44/65/87 (FIPS 204) against Wycheproof: key generation from
/// seeds, deterministic and hedged signing (byte-exact signatures), signing
/// of external μ, signing with expanded keys (including invalid keys), and
/// verification (malformed hints, norm violations, wrong lengths,
/// contexts).
library test.primitives.ml_dsa_test;

import 'dart:typed_data';

import 'package:castellum/primitives.dart';
import 'package:test/test.dart';

import '../wycheproof/data/mldsa_44_sign_noseed_vectors.dart';

import 'package:castellum_test_vectors/wycheproof/data/mldsa_44_sign_seed_vectors.dart';

import '../wycheproof/data/mldsa_44_verify_vectors.dart';
import '../wycheproof/data/mldsa_65_sign_noseed_vectors.dart';
import '../wycheproof/data/mldsa_65_sign_seed_vectors.dart';

import 'package:castellum_test_vectors/wycheproof/data/mldsa_65_verify_vectors.dart';

import '../wycheproof/data/mldsa_87_sign_noseed_vectors.dart';
import '../wycheproof/data/mldsa_87_sign_seed_vectors.dart';
import '../wycheproof/data/mldsa_87_verify_vectors.dart';

import 'package:castellum_test_vectors/wycheproof/src/util.dart';

Outcome _sign(MlDsa dsa, Uint8List sk, Case t) {
  final rnd = (t['rnd'] as String?) ?? '';
  final rndBytes = rnd.isEmpty ? Uint8List(32) : hex(rnd);
  final Uint8List sig;
  if ((t['mu'] as String?)?.isNotEmpty ?? false) {
    sig = dsa.signMu(sk, hex(t['mu']), rndBytes);
  } else {
    final ctx = hex((t['ctx'] as String?) ?? '');
    if (ctx.length > 255) return rejected('context too long');
    final mPrime = Uint8List.fromList([
      0,
      ctx.length,
      ...ctx,
      ...hex(t['msg']),
    ]);
    sig = dsa.signInternal(sk, mPrime, rndBytes);
    if (rnd.isEmpty) {
      // The public API gives the same deterministic signature.
      expect(
        dsa.sign(sk, hex(t['msg']), context: ctx, deterministic: true),
        sig,
      );
    }
  }
  return toHex(sig) == t['sig'] ? ok : wrong('signature differs');
}

void main() {
  final sets = [
    (
      MlDsa.mlDsa44,
      mldsa44SignSeedTestJson,
      mldsa44SignNoseedTestJson,
      mldsa44VerifyTestJson,
    ),
    (
      MlDsa.mlDsa65,
      mldsa65SignSeedTestJson,
      mldsa65SignNoseedTestJson,
      mldsa65VerifyTestJson,
    ),
    (
      MlDsa.mlDsa87,
      mldsa87SignSeedTestJson,
      mldsa87SignNoseedTestJson,
      mldsa87VerifyTestJson,
    ),
  ];
  for (final (dsa, seeded, expanded, verify) in sets) {
    group(dsa.name, () {
      runFile(seeded, (g) => 'sign, key from seed', (g, t) {
        final (pk, sk) = dsa.keyPairFromSeed(hex(g['privateSeed']));
        if (toHex(pk) != g['publicKey']) return wrong('public key');
        final o = _sign(dsa, sk, t);
        if (o.rejected || o.wrongValue != null) return o;
        return dsa.verify(
                  pk,
                  hex((t['msg'] as String?) ?? ''),
                  hex(t['sig']),
                  context: hex((t['ctx'] as String?) ?? ''),
                ) ||
                ((t['mu'] as String?)?.isNotEmpty ?? false)
            ? ok
            : wrong('own signature does not verify');
      });
      runFile(
        expanded,
        (g) => 'sign, expanded key',
        (g, t) => _sign(dsa, hex(g['privateKey']), t),
      );
      runFile(verify, (g) => 'verify', (g, t) {
        final ctx = hex((t['ctx'] as String?) ?? '');
        return dsa.verify(
              hex(g['publicKey']),
              hex(t['msg']),
              hex(t['sig']),
              context: ctx,
            )
            ? ok
            : rejected('signature not valid');
      });
      test('sizes, hedged signing, pre-hash', () {
        final (pk, sk) = dsa.keyPairFromSeed(dsa.generateSeed());
        expect(pk.length, dsa.publicKeyLength);
        expect(sk.length, dsa.privateKeyLength);
        final m = Uint8List.fromList([1, 2, 3]);
        final s1 = dsa.sign(sk, m), s2 = dsa.sign(sk, m);
        expect(s1, isNot(s2));
        expect(s1.length, dsa.signatureLength);
        expect(dsa.verify(pk, m, s1), isTrue);
        expect(dsa.verify(pk, m, s1, context: Uint8List(1)), isFalse);
        for (final ph in MlDsaPreHash.values) {
          final s = dsa.signPrehashed(sk, m, ph, context: Uint8List(2));
          expect(
            dsa.verifyPrehashed(pk, m, s, ph, context: Uint8List(2)),
            isTrue,
          );
          expect(dsa.verify(pk, m, s, context: Uint8List(2)), isFalse);
        }
      });
    });
  }
}
