// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Keys of X25519, X448, Ed25519 and Ed448 as byte strings ("octet key
/// pairs", RFC 8037), with their RFC 8410 identifiers, so that they can be
/// encoded with `KeyFormats` (SubjectPublicKeyInfo, PKCS#8, PEM).
library src.primitives.okp_keys;

import 'dart:typed_data';

import '../keys/key_types.dart';
import 'eddsa.dart';
import 'xdh.dart';

enum OkpAlgorithm {
  x25519('X25519', '1.3.101.110', 32, 32),
  x448('X448', '1.3.101.111', 56, 56),
  ed25519('Ed25519', '1.3.101.112', 32, 32),
  ed448('Ed448', '1.3.101.113', 57, 57);

  const OkpAlgorithm(
    this.name,
    this.oid,
    this.privateKeyLength,
    this.publicKeyLength,
  );

  final String name;

  /// RFC 8410 object identifier.
  final String oid;
  final int privateKeyLength;
  final int publicKeyLength;

  static OkpAlgorithm? forOid(String oid) {
    for (final a in values) {
      if (a.oid == oid) return a;
    }
    return null;
  }

  /// The public key that belongs to [privateKey].
  Uint8List derivePublicKey(Uint8List privateKey) => switch (this) {
    x25519 => X25519.instance.publicKey(privateKey),
    x448 => X448.instance.publicKey(privateKey),
    ed25519 => Ed25519.instance.publicKey(privateKey),
    ed448 => Ed448.instance.publicKey(privateKey),
  };
}

class OkpPublicKey implements PublicKeyData {
  final OkpAlgorithm algorithm;
  final Uint8List bytes;
  OkpPublicKey(this.algorithm, Uint8List bytes)
    : bytes = Uint8List.fromList(bytes) {
    if (bytes.length != algorithm.publicKeyLength) {
      throw ArgumentError(
        '${algorithm.name} public key must be ${algorithm.publicKeyLength} bytes',
      );
    }
  }
}

class OkpPrivateKey implements PrivateKeyData {
  final OkpAlgorithm algorithm;

  /// The private key (for EdDSA the seed of RFC 8032).
  final Uint8List bytes;

  OkpPrivateKey(this.algorithm, Uint8List bytes)
    : bytes = Uint8List.fromList(bytes) {
    if (bytes.length != algorithm.privateKeyLength) {
      throw ArgumentError(
        '${algorithm.name} private key must be ${algorithm.privateKeyLength} bytes',
      );
    }
  }

  OkpPublicKey get publicKey =>
      OkpPublicKey(algorithm, algorithm.derivePublicKey(bytes));

  /// Overwrites the key bytes with zeros.
  void destroy() => bytes.fillRange(0, bytes.length, 0);
}
