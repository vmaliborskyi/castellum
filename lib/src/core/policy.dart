// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Which algorithms and providers an application allows
/// (doc/DESIGN.md, 2.3).
library src.core.policy;

import '../safe/errors.dart';

import 'algorithm.dart';

final class Policy {
  /// Allows algorithms of status `compatibility`: classical public-key
  /// algorithms (Ed25519, X25519, ECDSA, RSA) alone, AES-128, ML-KEM-512,
  /// ML-DSA-44, scrypt, PBKDF2. Off by default: in new designs classical
  /// public-key algorithms appear only inside hybrids.
  final bool allowCompatibility;

  /// Lowest NIST security category allowed for algorithms that have one.
  final int minimumCategory;

  /// Algorithms switched off, for example after a published attack.
  final Set<String> denied;

  /// Providers allowed; null allows all.
  final Set<String>? providers;

  const Policy({
    this.allowCompatibility = false,
    this.minimumCategory = 0,
    this.denied = const {},
    this.providers,
  });

  /// For working with existing systems.
  const Policy.compatibility()
    : allowCompatibility = true,
      minimumCategory = 0,
      denied = const {},
      providers = null;

  /// Throws [PolicyViolation] unless [algorithm] is allowed.
  void check(AlgorithmInfo algorithm) {
    if (algorithm.status == AlgorithmStatus.compatibility &&
        !allowCompatibility) {
      throw PolicyViolation(
        '$algorithm is for compatibility only; enable it in the policy',
      );
    }
    if (denied.contains(algorithm.id)) {
      throw PolicyViolation('$algorithm is denied by the policy');
    }
    if (algorithm.category != 0 && algorithm.category < minimumCategory) {
      throw PolicyViolation(
        '$algorithm is below security category '
        '$minimumCategory',
      );
    }
  }

  bool allowsProvider(String name) => providers?.contains(name) ?? true;
}
