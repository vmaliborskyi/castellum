// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Providers: sets of implementations behind the contracts
/// (doc/DESIGN.md, 2.1).
library src.core.provider;

import 'contracts.dart';

abstract interface class CryptoProvider {
  /// Short stable name, for example `dart`, `webcrypto`, `native`.
  String get name;
  String get version;

  /// Whether this provider can do [algorithmId] on this platform, now.
  bool supports(String algorithmId);

  /// The implementation, or null when not supported.
  CryptoAlgorithm? create(String algorithmId);
}
