// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// The Castellum core: one contract per kind of block, swappable providers,
/// one policy, and a report of what is used (doc/DESIGN.md).
///
/// ```dart
/// final crypto = Crypto();
/// final aead = crypto.aead('AES-256-GCM-SIV');
/// final key = await aead.newKey();
/// final c = await aead.seal(key, nonce, message);
/// ```
library core;

export 'src/core/algorithm.dart';
export 'src/core/catalog.dart';
export 'src/core/contracts.dart';
export 'src/core/crypto.dart' show Crypto, UsageRecord;
export 'src/core/dart_provider.dart' show DartProvider;
export 'src/core/dart_provider_classic.dart' show ecdsaDerToRaw, ecdsaRawToDer;
export 'src/core/hpke.dart';
export 'src/core/keys.dart';
export 'src/core/policy.dart';
export 'src/core/provider.dart';
export 'src/safe/errors.dart';
