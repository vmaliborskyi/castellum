// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// The primitives take their randomness through [RandomBytes]: the
/// platform generator by default, or the caller's own (here a fixed
/// sequence, so that the results can be checked against the deterministic
/// forms).
library;

import 'dart:typed_data';

import 'package:castellum/primitives.dart';
import 'package:test/test.dart';

final class _Fixed implements RandomBytes {
  int _next = 0;
  final List<int> asked = [];

  @override
  Uint8List nextBytes(int length) {
    asked.add(length);
    return Uint8List.fromList(
      List.generate(length, (i) => (_next++ * 37 + 11) & 0xff),
    );
  }
}

void main() {
  test('the default is the platform generator', () {
    final a = OsRandom.instance.nextBytes(32);
    final b = OsRandom.instance.nextBytes(32);
    expect(a, hasLength(32));
    expect(a, isNot(b));
    expect(OsRandom.instance.nextBytes(0), isEmpty);
  });

  test('X25519 keys and ML-KEM encapsulation use the given source', () {
    final r = _Fixed();
    final sk = X25519.instance.generatePrivateKey(random: r);
    expect(r.asked, [32]);
    expect(sk, _Fixed().nextBytes(32));

    final kem = MlKem.mlKem768;
    final (ek, _) = kem.keyPairFromSeed(kem.generateSeed(random: _Fixed()));
    final r2 = _Fixed();
    final (ct, ss) = kem.encapsulate(ek, random: r2);
    final (ct2, ss2) = kem.encapsulateDeterministic(ek, _Fixed().nextBytes(32));
    expect(r2.asked, [32]);
    expect(ct, ct2);
    expect(ss, ss2);
  });
}
