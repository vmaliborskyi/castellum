// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Keys that know their algorithm (doc/DESIGN.md, 1.2 rule 5).
library src.core.keys;

import 'dart:typed_data';

import '../safe/errors.dart';

import 'algorithm.dart';

/// Common part of the core key types: the algorithm, and either the key
/// bytes or a provider handle (a key that cannot leave its provider, such
/// as a non-extractable WebCrypto or Keystore key).
abstract base class CoreKey {
  final AlgorithmInfo algorithm;
  Uint8List? _bytes;

  /// The provider that made the handle, and the handle itself.
  final String? provider;
  final Object? handle;

  CoreKey._(this.algorithm, Uint8List? bytes, this.provider, this.handle)
    : _bytes = bytes == null ? null : Uint8List.fromList(bytes);

  /// Whether the key bytes can be read.
  bool get extractable => _bytes != null;

  /// The key bytes. Throws [KeyInvalid] for a key held by a provider or a
  /// destroyed key.
  Uint8List get bytes {
    final b = _bytes;
    if (b == null) throw KeyInvalid('$algorithm key is not extractable');
    return Uint8List.fromList(b);
  }

  /// Overwrites the key bytes in memory; the key cannot be used after.
  void destroy() {
    _bytes?.fillRange(0, _bytes!.length, 0);
    _bytes = null;
  }

  /// Throws [KeyInvalid] unless this key is for [expected].
  void checkFor(AlgorithmInfo expected) {
    if (!identical(algorithm, expected) && algorithm.id != expected.id) {
      throw KeyInvalid('a $algorithm key used with $expected');
    }
  }
}

/// A symmetric key (AEAD, MAC).
final class SecretKey extends CoreKey {
  SecretKey(AlgorithmInfo algorithm, Uint8List bytes)
    : super._(algorithm, bytes, null, null);
  SecretKey.handle(AlgorithmInfo algorithm, String provider, Object handle)
    : super._(algorithm, null, provider, handle);
}

/// A public key (KEM encapsulation key, signature verification key).
final class PublicKey extends CoreKey {
  PublicKey(AlgorithmInfo algorithm, Uint8List bytes)
    : super._(algorithm, bytes, null, null);
  PublicKey.handle(AlgorithmInfo algorithm, String provider, Object handle)
    : super._(algorithm, null, provider, handle);
}

/// A private key. For ML-KEM and ML-DSA the bytes are the seed (FIPS 203
/// and 204, RFC 9935 and 9881 seed form); for Composite ML-DSA the RFC
/// 10073 private key; for EdDSA the RFC 8032 seed.
final class PrivateKey extends CoreKey {
  PrivateKey(AlgorithmInfo algorithm, Uint8List bytes)
    : super._(algorithm, bytes, null, null);
  PrivateKey.handle(AlgorithmInfo algorithm, String provider, Object handle)
    : super._(algorithm, null, provider, handle);
}

/// A private key with its public key.
final class KeyPair {
  final PublicKey publicKey;
  final PrivateKey privateKey;
  KeyPair(this.publicKey, this.privateKey);
}
