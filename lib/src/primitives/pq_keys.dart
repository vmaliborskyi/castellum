// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Key objects for ML-DSA (RFC 9881), ML-KEM (RFC 9935) and Composite
/// ML-DSA (RFC 10073), so that `KeyEncoding` can write and read them as
/// SubjectPublicKeyInfo and PKCS#8.
library src.primitives.pq_keys;

import 'dart:typed_data';

import '../keys/key_types.dart';
import 'composite_ml_dsa.dart';
import 'ml_dsa.dart';
import 'ml_kem.dart';

String mlDsaOid(MlDsa a) => switch (a.name) {
  'ML-DSA-44' => '2.16.840.1.101.3.4.3.17',
  'ML-DSA-65' => '2.16.840.1.101.3.4.3.18',
  _ => '2.16.840.1.101.3.4.3.19',
};

String mlKemOid(MlKem a) => switch (a.name) {
  'ML-KEM-512' => '2.16.840.1.101.3.4.4.1',
  'ML-KEM-768' => '2.16.840.1.101.3.4.4.2',
  _ => '2.16.840.1.101.3.4.4.3',
};

MlDsa? mlDsaForOid(String oid) {
  for (final a in [MlDsa.mlDsa44, MlDsa.mlDsa65, MlDsa.mlDsa87]) {
    if (mlDsaOid(a) == oid) return a;
  }
  return null;
}

MlKem? mlKemForOid(String oid) {
  for (final a in [MlKem.mlKem512, MlKem.mlKem768, MlKem.mlKem1024]) {
    if (mlKemOid(a) == oid) return a;
  }
  return null;
}

CompositeMlDsa? compositeForOid(String oid) {
  for (final a in CompositeMlDsa.values) {
    if (a.oid == oid) return a;
  }
  return null;
}

class MlDsaPublicKey implements PublicKeyData {
  final MlDsa algorithm;
  final Uint8List bytes;
  MlDsaPublicKey(this.algorithm, Uint8List bytes)
    : bytes = Uint8List.fromList(bytes) {
    if (bytes.length != algorithm.publicKeyLength) {
      throw ArgumentError(
        '${algorithm.name} public key must be '
        '${algorithm.publicKeyLength} bytes',
      );
    }
  }
}

/// An ML-DSA private key: the 32-byte seed (preferred) and/or the expanded
/// key of FIPS 204.
class MlDsaPrivateKey implements PrivateKeyData {
  final MlDsa algorithm;
  final Uint8List? seed;
  Uint8List? _expanded;

  MlDsaPrivateKey.fromSeed(this.algorithm, Uint8List seed)
    : seed = Uint8List.fromList(seed) {
    if (seed.length != 32) throw ArgumentError('ML-DSA seed must be 32 bytes');
  }

  MlDsaPrivateKey.fromExpanded(this.algorithm, Uint8List expanded)
    : seed = null,
      _expanded = Uint8List.fromList(expanded) {
    if (expanded.length != algorithm.privateKeyLength) {
      throw ArgumentError(
        '${algorithm.name} expanded key must be '
        '${algorithm.privateKeyLength} bytes',
      );
    }
  }

  /// The expanded private key (computed from the seed when needed).
  Uint8List get expanded => _expanded ??= algorithm.keyPairFromSeed(seed!).$2;

  /// The public key (from the seed, or recomputed from the expanded key).
  MlDsaPublicKey get publicKey {
    final s = seed;
    return MlDsaPublicKey(
      algorithm,
      s != null
          ? algorithm.keyPairFromSeed(s).$1
          : algorithm.publicKeyFromPrivateKey(expanded),
    );
  }

  void destroy() {
    seed?.fillRange(0, seed!.length, 0);
    _expanded?.fillRange(0, _expanded!.length, 0);
  }
}

class MlKemPublicKey implements PublicKeyData {
  final MlKem algorithm;
  final Uint8List bytes;
  MlKemPublicKey(this.algorithm, Uint8List bytes)
    : bytes = Uint8List.fromList(bytes) {
    algorithm.checkEncapsulationKey(bytes);
  }
}

/// An ML-KEM private key: the 64-byte seed (preferred) and/or the expanded
/// decapsulation key of FIPS 203.
class MlKemPrivateKey implements PrivateKeyData {
  final MlKem algorithm;
  final Uint8List? seed;
  Uint8List? _expanded;

  MlKemPrivateKey.fromSeed(this.algorithm, Uint8List seed)
    : seed = Uint8List.fromList(seed) {
    if (seed.length != 64) throw ArgumentError('ML-KEM seed must be 64 bytes');
  }

  MlKemPrivateKey.fromExpanded(this.algorithm, Uint8List expanded)
    : seed = null,
      _expanded = Uint8List.fromList(expanded) {
    if (expanded.length != algorithm.decapsulationKeyLength) {
      throw ArgumentError(
        '${algorithm.name} expanded key must be '
        '${algorithm.decapsulationKeyLength} bytes',
      );
    }
  }

  Uint8List get expanded => _expanded ??= algorithm.keyPairFromSeed(seed!).$2;

  MlKemPublicKey get publicKey =>
      MlKemPublicKey(algorithm, algorithm.encapsulationKeyOf(expanded));

  void destroy() {
    seed?.fillRange(0, seed!.length, 0);
    _expanded?.fillRange(0, _expanded!.length, 0);
  }
}

class CompositeMlDsaPublicKey implements PublicKeyData {
  final CompositeMlDsa algorithm;
  final Uint8List bytes;
  CompositeMlDsaPublicKey(this.algorithm, Uint8List bytes)
    : bytes = Uint8List.fromList(bytes);
}

class CompositeMlDsaPrivateKey implements PrivateKeyData {
  final CompositeMlDsa algorithm;
  final Uint8List bytes;
  CompositeMlDsaPrivateKey(this.algorithm, Uint8List bytes)
    : bytes = Uint8List.fromList(bytes);

  CompositeMlDsaPublicKey get publicKey =>
      CompositeMlDsaPublicKey(algorithm, algorithm.publicKey(bytes));

  void destroy() => bytes.fillRange(0, bytes.length, 0);
}
