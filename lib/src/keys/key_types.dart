// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// The key objects that the key formats (key_formats.dart) encode and
/// decode: [PublicKeyData] and [PrivateKeyData] are implemented by the
/// RSA, EC, X25519/X448/Ed25519/Ed448, ML-DSA, ML-KEM and Composite ML-DSA
/// key classes of the core.
library;

/// A public key that has a standard encoding.
abstract interface class PublicKeyData {}

/// A private key that has a standard encoding.
abstract interface class PrivateKeyData {}
