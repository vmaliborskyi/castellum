// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Errors of the safe API (doc/SAFE_API.md, section 9) and of the core
/// contracts (doc/DESIGN.md, section 1.2, rule 4).
library src.safe.errors;

/// Base class of every failure the safe API reports for bad input.
/// Programming errors (wrong argument types, misuse) are ArgumentError or
/// StateError.
sealed class CastellumException implements Exception {
  final String message;
  const CastellumException(this.message);
  @override
  String toString() => '$runtimeType: $message';
}

/// A ciphertext could not be decrypted: wrong key, wrong associated data,
/// damaged or truncated data. Every cause gives this one exception with
/// one message, so that failures reveal nothing about the data.
class DecryptionFailed extends CastellumException {
  const DecryptionFailed() : super('decryption failed');
}

class SignatureInvalid extends CastellumException {
  const SignatureInvalid() : super('signature invalid');
}

class MacInvalid extends CastellumException {
  const MacInvalid() : super('MAC invalid');
}

/// No enabled key of the key set has the key ID found in the data.
class KeyNotFound extends CastellumException {
  const KeyNotFound(super.message);
}

/// A serialized key set is malformed, or a key set operation would make
/// it invalid (no primary key, primary not enabled, kinds mixed).
class KeySetInvalid extends CastellumException {
  const KeySetInvalid(super.message);
}

class UnsupportedTemplate extends CastellumException {
  const UnsupportedTemplate(super.message);
}

/// The platform cannot do what was asked (for example a platform key
/// store that is not available here).
class PlatformUnsupported extends CastellumException {
  const PlatformUnsupported(super.message);
}

/// A key is malformed, of the wrong length, or belongs to another
/// algorithm than the one it is used with.
class KeyInvalid extends CastellumException {
  const KeyInvalid(super.message);
}

/// No provider offers the algorithm, or its name is unknown.
class UnsupportedAlgorithm extends CastellumException {
  const UnsupportedAlgorithm(super.message);
}

/// The policy does not allow the algorithm or provider.
class PolicyViolation extends CastellumException {
  const PolicyViolation(super.message);
}
