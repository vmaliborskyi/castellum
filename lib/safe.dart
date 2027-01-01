// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Castellum's safe API (doc/SAFE_API.md): authenticated encryption,
/// streaming and deterministic encryption, hybrid post-quantum public-key
/// encryption, hybrid post-quantum signatures, MACs, key derivation and
/// password hashing — with key sets, rotation, versioned formats and one
/// error per kind of failure. Applications should use this library; the
/// building blocks are in `package:castellum/primitives.dart`.
///
/// ```dart
/// final keys = await KeySetManager.generate(Templates.aead);
/// final stored = await keys.encryptWithPassword(password);
/// final aead = await keys.aead();
/// final box = await aead.encrypt(utf8.encode('secret'), associatedData: userId);
/// final back = await aead.decrypt(box, associatedData: userId);
/// ```
library safe;

export 'src/safe/errors.dart';
export 'src/safe/kdf.dart';
export 'src/safe/keyset.dart'
    show KeySet, KeySetManager, KeyStore, SafeKey, KeyStatus;
export 'src/safe/recipes.dart' hide streamingAeadForTest;
export 'src/safe/templates.dart';
