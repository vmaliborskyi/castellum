// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Key encapsulation mechanisms with one interface: ML-KEM (FIPS 203, keys
/// in the 64-byte seed format) and the PQ/T hybrid KEMs of
/// draft-irtf-cfrg-concrete-hybrid-kems-04 (CG framework of
/// draft-irtf-cfrg-hybrid-kems-12): MLKEM768-X25519 (= X-Wing,
/// draft-connolly-cfrg-xwing-kem-11), MLKEM768-P256 and MLKEM1024-P384.
///
/// Private (decapsulation) keys are seeds: 64 bytes for ML-KEM, 32 bytes
/// for the hybrids; everything else is derived from them.
library src.primitives.kem;

import 'dart:convert';
import 'dart:typed_data';

import '../hash/hash.dart';
import '../hash/sha3.dart';

import '../ec/curve.dart';

import '../foundation/os_random.dart';
import 'ml_kem.dart';
import 'xdh.dart';
import '../foundation/bytes.dart';

/// A malformed key or ciphertext, or an invalid point.
class KemException implements Exception {
  final String message;
  KemException(this.message);
  @override
  String toString() => 'KemException: $message';
}

abstract class Kem {
  String get name;
  int get seedLength;
  int get encapsulationKeyLength;
  int get ciphertextLength;
  int get sharedSecretLength => 32;

  /// Bytes of randomness [encapsulateDeterministic] takes.
  int get randomnessLength;

  /// A new private key (seed) from [random] (default: the operating
  /// system).
  Uint8List generatePrivateKey({RandomBytes? random}) =>
      (random ?? OsRandom.instance).nextBytes(seedLength);

  /// The public (encapsulation) key of [privateKey].
  Uint8List publicKey(Uint8List privateKey);

  (Uint8List ciphertext, Uint8List sharedSecret) encapsulate(
    Uint8List publicKey, {
    RandomBytes? random,
  }) {
    final r = (random ?? OsRandom.instance).nextBytes(randomnessLength);
    final out = encapsulateDeterministic(publicKey, r);
    r.fillRange(0, r.length, 0);
    return out;
  }

  /// EncapsDerand: encapsulation with the given randomness (test vectors).
  (Uint8List, Uint8List) encapsulateDeterministic(
    Uint8List publicKey,
    Uint8List randomness,
  );

  Uint8List decapsulate(Uint8List privateKey, Uint8List ciphertext);

  static final mlKem512 = MlKemSeeded(MlKem.mlKem512);
  static final mlKem768 = MlKemSeeded(MlKem.mlKem768);
  static final mlKem1024 = MlKemSeeded(MlKem.mlKem1024);
  static final xWing = HybridKem._xWing();
  static final mlKem768P256 = HybridKem._p256();
  static final mlKem1024P384 = HybridKem._p384();
}

/// ML-KEM with 64-byte seed private keys.
class MlKemSeeded extends Kem {
  final MlKem kem;
  MlKemSeeded(this.kem);

  @override
  String get name => kem.name;
  @override
  int get seedLength => 64;
  @override
  int get encapsulationKeyLength => kem.encapsulationKeyLength;
  @override
  int get ciphertextLength => kem.ciphertextLength;
  @override
  int get randomnessLength => 32;

  @override
  Uint8List publicKey(Uint8List privateKey) =>
      kem.keyPairFromSeed(privateKey).$1;

  @override
  (Uint8List, Uint8List) encapsulateDeterministic(
    Uint8List publicKey,
    Uint8List randomness,
  ) {
    try {
      return kem.encapsulateDeterministic(publicKey, randomness);
    } on MlKemException catch (e) {
      throw KemException(e.message);
    }
  }

  @override
  Uint8List decapsulate(Uint8List privateKey, Uint8List ciphertext) {
    try {
      final (_, dk) = kem.keyPairFromSeed(privateKey);
      final ss = kem.decapsulate(dk, ciphertext);
      dk.fillRange(0, dk.length, 0);
      return ss;
    } on MlKemException catch (e) {
      throw KemException(e.message);
    }
  }
}

/// The traditional "nominal group" of a hybrid KEM.
abstract class _Group {
  int get seedLength;
  int get elementLength;
  Uint8List randomScalar(Uint8List seed);
  Uint8List expBase(Uint8List scalar);
  Uint8List exp(Uint8List element, Uint8List scalar); // returns shared secret
}

class _X25519Group extends _Group {
  @override
  int get seedLength => 32;
  @override
  int get elementLength => 32;
  @override
  Uint8List randomScalar(Uint8List seed) => Uint8List.fromList(seed);
  @override
  Uint8List expBase(Uint8List scalar) => X25519.instance.publicKey(scalar);
  @override
  Uint8List exp(Uint8List element, Uint8List scalar) =>
      X25519.instance.scalarMult(scalar, element);
}

class _NistGroup extends _Group {
  final EcCurve curve;
  final int scalarLength;
  @override
  final int seedLength;
  late final Uint8List _order = _bytes(curve.n, scalarLength);

  _NistGroup(String curve, this.scalarLength, this.seedLength)
    : curve = EcCurve.byName(curve)!;

  @override
  int get elementLength => 1 + 2 * scalarLength;

  static Uint8List _bytes(BigInt v, int len) {
    final out = Uint8List(len);
    var x = v;
    for (var i = len - 1; i >= 0; i--) {
      out[i] = (x & BigInt.from(0xff)).toInt();
      x >>= 8;
    }
    return out;
  }

  // 1 if 0 < a < order (big-endian bytes), without early exits.
  int _valid(Uint8List a) {
    var borrow = 0, nonZero = 0;
    for (var i = scalarLength - 1; i >= 0; i--) {
      final d = a[i] - _order[i] - borrow;
      borrow = ctIsNegative(d);
      nonZero |= a[i];
    }
    return borrow & ctIsNegative(-nonZero);
  }

  @override
  Uint8List randomScalar(Uint8List seed) {
    // Rejection sampling over consecutive chunks; every chunk is examined
    // and the first valid one selected arithmetically.
    final out = Uint8List(scalarLength);
    var found = 0;
    for (var s = 0; s + scalarLength <= seed.length; s += scalarLength) {
      final chunk = Uint8List.sublistView(seed, s, s + scalarLength);
      final take = _valid(chunk) & (1 - found);
      for (var i = 0; i < scalarLength; i++) {
        out[i] ^= (out[i] ^ chunk[i]) & -take;
      }
      found |= take;
    }
    if (found == 0) throw KemException('rejection sampling failed');
    return out;
  }

  @override
  Uint8List expBase(Uint8List scalar) {
    try {
      return curve.publicKey(scalar);
    } on EcException catch (e) {
      throw KemException(e.message);
    }
  }

  @override
  Uint8List exp(Uint8List element, Uint8List scalar) {
    if (element.length != elementLength || element[0] != 4) {
      throw KemException('point must be uncompressed');
    }
    try {
      return curve.ecdh(scalar, element);
    } on EcException catch (e) {
      throw KemException('invalid point: ${e.message}');
    }
  }
}

/// A PQ/T hybrid KEM of the CG framework (ML-KEM + a nominal group,
/// SHAKE256 as PRG, SHA3-256 with the C2PRI combiner).
class HybridKem extends Kem {
  @override
  final String name;
  final MlKem _pq;
  final _Group _t;
  final Uint8List _label;

  HybridKem._(this.name, this._pq, this._t, List<int> label)
    : _label = Uint8List.fromList(label);

  HybridKem._xWing()
    : this._('MLKEM768-X25519', MlKem.mlKem768, _X25519Group(), [
        0x5c,
        0x2e,
        0x2f,
        0x2f,
        0x5e,
        0x5c,
      ]);
  HybridKem._p256()
    : this._(
        'MLKEM768-P256',
        MlKem.mlKem768,
        _NistGroup('secp256r1', 32, 128),
        ascii.encode('MLKEM768-P256'),
      );
  HybridKem._p384()
    : this._(
        'MLKEM1024-P384',
        MlKem.mlKem1024,
        _NistGroup('secp384r1', 48, 48),
        ascii.encode('MLKEM1024-P384'),
      );

  @override
  int get seedLength => 32;
  @override
  int get encapsulationKeyLength =>
      _pq.encapsulationKeyLength + _t.elementLength;
  @override
  int get ciphertextLength => _pq.ciphertextLength + _t.elementLength;
  @override
  int get randomnessLength => 32 + _t.seedLength;

  (Uint8List ekPq, Uint8List ekT, Uint8List dkPq, Uint8List dkT) _expand(
    Uint8List seed,
  ) {
    if (seed.length != 32) throw KemException('private key must be 32 bytes');
    final full = Shake.shake256.digest(seed, 64 + _t.seedLength);
    final (ekPq, dkPq) = _pq.keyPairFromSeed(
      Uint8List.sublistView(full, 0, 64),
    );
    final dkT = _t.randomScalar(Uint8List.sublistView(full, 64));
    final ekT = _t.expBase(dkT);
    full.fillRange(0, full.length, 0);
    return (ekPq, ekT, dkPq, dkT);
  }

  Uint8List _combine(
    Uint8List ssPq,
    Uint8List ssT,
    Uint8List ctT,
    Uint8List ekT,
  ) {
    final h = Sha3.sha3_256.start();
    for (final p in [ssPq, ssT, ctT, ekT, _label]) {
      h.add(p);
    }
    return h.close();
  }

  @override
  Uint8List publicKey(Uint8List privateKey) {
    final (ekPq, ekT, dkPq, dkT) = _expand(privateKey);
    dkPq.fillRange(0, dkPq.length, 0);
    dkT.fillRange(0, dkT.length, 0);
    return Uint8List.fromList([...ekPq, ...ekT]);
  }

  @override
  (Uint8List, Uint8List) encapsulateDeterministic(
    Uint8List publicKey,
    Uint8List randomness,
  ) {
    if (publicKey.length != encapsulationKeyLength) {
      throw KemException('public key must be $encapsulationKeyLength bytes');
    }
    if (randomness.length != randomnessLength) {
      throw KemException('randomness must be $randomnessLength bytes');
    }
    final n = _pq.encapsulationKeyLength;
    final ekPq = Uint8List.sublistView(publicKey, 0, n);
    final ekT = Uint8List.sublistView(publicKey, n);
    final Uint8List ctPq, ssPq;
    try {
      (ctPq, ssPq) = _pq.encapsulateDeterministic(
        ekPq,
        Uint8List.sublistView(randomness, 0, 32),
      );
    } on MlKemException catch (e) {
      throw KemException(e.message);
    }
    final skE = _t.randomScalar(Uint8List.sublistView(randomness, 32));
    final ctT = _t.expBase(skE);
    final ssT = _t.exp(ekT, skE);
    final ss = _combine(ssPq, ssT, ctT, ekT);
    for (final x in [skE, ssT, ssPq]) {
      x.fillRange(0, x.length, 0);
    }
    return (Uint8List.fromList([...ctPq, ...ctT]), ss);
  }

  @override
  Uint8List decapsulate(Uint8List privateKey, Uint8List ciphertext) {
    if (ciphertext.length != ciphertextLength) {
      throw KemException('ciphertext must be $ciphertextLength bytes');
    }
    final n = _pq.ciphertextLength;
    final ctPq = Uint8List.sublistView(ciphertext, 0, n);
    final ctT = Uint8List.sublistView(ciphertext, n);
    final (_, ekT, dkPq, dkT) = _expand(privateKey);
    final ssPq = _pq.decapsulate(dkPq, ctPq);
    final ssT = _t.exp(ctT, dkT);
    final ss = _combine(ssPq, ssT, ctT, ekT);
    for (final x in [dkPq, dkT, ssPq, ssT]) {
      x.fillRange(0, x.length, 0);
    }
    return ss;
  }
}
